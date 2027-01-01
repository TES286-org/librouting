//! The daemon-owned surfaces no engine reload re-applies.
//!
//! Every daemon mode spawns a fixed set of management surfaces at
//! boot: the runtime API listener (`api_socket`), the metrics
//! endpoint (`metrics_addr`), the kernel mirror (`install_kernel` +
//! `kernel { export_filter }`, the preferred source it
//! stamps), the BMP sender (`bmp_target`, where a BGP engine runs)
//! and the privilege drop (`user` / `group`). A SIGHUP reload swaps
//! none of them - their sockets, threads and netlink handles are
//! owned by the threads that spawned them.
//!
//! The reload report must not hide that gap: an operator editing
//! `metrics_addr` must see a restart-required line, not a "no network
//! changes" reload that changed nothing. This module gives each
//! daemon's reload report the same honesty contract the protocol
//! surfaces already follow
//! ([`crate::daemon_ldp::LdpStaticSurface`], the OSPF identity
//! snapshot): the daemon snapshots the startup file's own surface at
//! boot - a file-only parse, so a CLI flag that set a key never
//! enters the comparison - and every reload diffs the fresh parse
//! against the snapshot, reporting one restart-required line per
//! moved group instead of applying nothing in silence.

use crate::daemon_config::{DaemonConfig, ReloadIdentity};

/// The engines the running daemon actually entered. Startup-only keys
/// are compared only for the engines that consume them, so a key the
/// daemon never read stays out of the reload report: `redistributes`
/// and `aggregates` are applied once by BGP, Babel and OSPF daemons;
/// `labeled_networks` is originated only at BGP startup;
/// `babel_import_kernel_routes` is consumed only by a Babel engine;
/// `ospf_version` picks the OSPF engine at dispatch; and the BMP
/// sender (`bmp_target`) is spawned only by a BGP engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SurfaceEngines {
    pub(crate) bgp: bool,
    pub(crate) babel: bool,
    pub(crate) ospf: bool,
}

impl SurfaceEngines {
    /// Derive the engine flags from a resolved protocol set.
    pub(crate) fn from_protocols<S: AsRef<str>>(protocols: &[S]) -> Self {
        let has = |name: &str| protocols.iter().any(|p| p.as_ref() == name);
        Self {
            bgp: has("bgp"),
            babel: has("babel"),
            ospf: has("ospf"),
        }
    }
}

/// The `[shutdown]` block a daemon that installed the drain controller
/// booted with - the comparison behind the restart-required receipt
/// every such daemon's reload owes the block (the controller and its
/// front-of-chain import gate are built once, at startup, so a swap
/// under a running daemon would leave the existing gate guarding the
/// imports while a new controller accepted `shutdown drain` commands).
/// Daemons without a drain controller (the BMP collector) never
/// compare one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ShutdownSurface {
    /// `mode` - `immediate` (the default) or `drain`.
    pub(crate) mode: String,
    /// `drain_rate` - the per-second withdrawal cap of the drain.
    pub(crate) drain_rate: u32,
    /// `max_wait` - the drain's hard ceiling, in seconds.
    pub(crate) max_wait: u32,
}

impl ShutdownSurface {
    /// Capture the block off a resolved configuration.
    pub(crate) fn of(cfg: &DaemonConfig) -> Self {
        Self {
            mode: cfg.shutdown_mode.clone(),
            drain_rate: cfg.shutdown_drain_rate_per_sec,
            max_wait: cfg.shutdown_drain_max_wait_secs,
        }
    }

    /// One restart-required line per moved key, empty for an unchanged
    /// block - the same discipline every other reload diff keeps.
    pub(crate) fn moved_lines(&self, fresh: &Self) -> Vec<String> {
        if *self == *fresh {
            return Vec::new();
        }
        let mut moved = Vec::new();
        if self.mode != fresh.mode {
            moved.push(format!("mode {} -> {}", self.mode, fresh.mode));
        }
        if self.drain_rate != fresh.drain_rate {
            moved.push(format!(
                "drain-rate {}/s -> {}/s",
                self.drain_rate, fresh.drain_rate
            ));
        }
        if self.max_wait != fresh.max_wait {
            moved.push(format!(
                "max-wait {}s -> {}s",
                self.max_wait, fresh.max_wait
            ));
        }
        vec![format!(
            "reload: shutdown {} is a startup-only install; restart required to apply",
            moved.join(", ")
        )]
    }
}

/// The daemon-owned configuration a reload does not re-apply, as one
/// comparable snapshot. Engine-gated fields are zeroed on both sides
/// where the engine that consumes them is not running.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct DaemonStaticSurface {
    /// `api_socket` - the runtime API Unix socket path (0600).
    pub(crate) api_socket: Option<String>,
    /// `metrics_addr` - the Prometheus endpoint listener.
    pub(crate) metrics_addr: Option<String>,
    /// `install_kernel` - the netlink mirror's lifetime.
    pub(crate) install_kernel: bool,
    /// `kernel { export_filter }` - the filter compiled at mirror
    /// spawn. The name alone is not the identity: a body edit changes
    /// the referenced `[[filter]]` table while the mirror keeps the
    /// definition it compiled at spawn, so the surface compares the
    /// resolved body beside the name (`kernel_export_filter_body`)
    /// and a body edit gets the same restart-required receipt.
    pub(crate) kernel_export_filter: Option<String>,
    /// The rendered `[[filter]]` body `kernel_export_filter` resolves
    /// to - `None` when no filter is named. The rendered form (the
    /// same Debug shape the policy digest hashes) means two spellings
    /// of one body compare equal, and a whitespace-only edit does not
    /// fire a false receipt.
    pub(crate) kernel_export_filter_body: Option<String>,
    /// The preferred source the mirror stamps (the global
    /// `local_address`, `local_address_v6` pair - `KernelPrefsrc`).
    /// Only meaningful while the mirror runs, so a comparison where
    /// neither side sets `install_kernel` skips the pair.
    pub(crate) prefsrc_v4: Option<String>,
    pub(crate) prefsrc_v6: Option<String>,
    /// `bmp_target` - the BMP sender's monitoring station.
    pub(crate) bmp_target: Option<String>,
    /// `user` / `group` - the privilege drop, applied once at boot.
    pub(crate) user: Option<String>,
    pub(crate) group: Option<String>,
    /// `protocol` / `protocols` - the resolved protocol set. Always
    /// compared: changing the set starts engines a running daemon
    /// never entered.
    pub(crate) protocol_set: Vec<String>,
    /// `[[redistribute]]` and `[[aggregate]]` - installed once on the
    /// shared router at startup.
    pub(crate) redistributes: Vec<crate::daemon_config::RedistributeSpec>,
    pub(crate) aggregates: Vec<crate::daemon_config::AggregateSpec>,
    /// `[babel] import_kernel_routes` - read once by the startup
    /// connected-route import.
    pub(crate) babel_import_kernel_routes: bool,
    /// `[babel] import_filter` / `export_filter` - the filter names
    /// the Babel engine compiles once, at startup (the import hook is
    /// pushed onto the router's chain; the export filter is captured
    /// by the announce loop). A change reports a restart-required
    /// receipt, the same contract every other startup-built filter
    /// follows. Zeroed on both sides where no Babel engine runs.
    pub(crate) babel_import_filter: Option<String>,
    pub(crate) babel_export_filter: Option<String>,
    /// The rendered `[[filter]]` bodies the two names resolve to -
    /// `None` when a name is absent, `Some(None)` when the name
    /// references no filter (a broken reference the startup path
    /// logged). A body edit under an unchanged name counts as a
    /// filter change, exactly like the kernel mirror's twin.
    pub(crate) babel_filter_bodies: (Option<String>, Option<String>),
    /// `networks` labelled sibling `labeled_networks` - originated
    /// once at BGP startup.
    pub(crate) labeled_networks: Vec<String>,
    /// `[ospf] version` - selects the OSPFv2 or OSPFv3 engine before
    /// startup.
    pub(crate) ospf_version: String,
}

impl DaemonStaticSurface {
    /// Resolve a filter name to the `[[filter]]` body it references -
    /// `None` when the name references no filter (a broken reference
    /// the consuming startup path logged). The rendered `Debug` form
    /// means the comparison sees the same shape on both sides without
    /// a hand-rolled renderer, and two spellings of one body compare
    /// equal.
    fn filter_body(cfg: &DaemonConfig, name: &str) -> Option<String> {
        cfg.filters
            .iter()
            .find(|f| f.name.as_deref() == Some(name))
            .map(|f| format!("{f:?}"))
    }

    /// Resolve `kernel { export_filter }` to the `[[filter]]` body it
    /// references - `None` when no filter is named.
    fn kernel_filter_body(cfg: &DaemonConfig, name: &Option<String>) -> Option<String> {
        Self::filter_body(cfg, name.as_deref()?)
    }

    /// Read the surface off a parsed config. `engines` describes the
    /// running daemon; both the snapshot and the fresh parse of one
    /// daemon must pass the same flags or the comparison would see a
    /// key appear from nowhere.
    pub(crate) fn of(cfg: &DaemonConfig, engines: SurfaceEngines) -> Self {
        let cross_protocol = engines.bgp || engines.babel || engines.ospf;
        Self {
            api_socket: cfg.api_socket.clone(),
            metrics_addr: cfg.metrics_addr.clone(),
            install_kernel: cfg.install_kernel,
            kernel_export_filter: cfg.kernel_export_filter.clone(),
            kernel_export_filter_body: Self::kernel_filter_body(cfg, &cfg.kernel_export_filter),
            prefsrc_v4: cfg.local_address.clone(),
            prefsrc_v6: cfg.local_address_v6.clone(),
            bmp_target: engines.bgp.then(|| cfg.bmp_target.clone()).flatten(),
            user: cfg.user.clone(),
            group: cfg.group.clone(),
            protocol_set: cfg.protocol_set(),
            redistributes: if cross_protocol {
                cfg.redistributes.clone()
            } else {
                Vec::new()
            },
            aggregates: if cross_protocol {
                cfg.aggregates.clone()
            } else {
                Vec::new()
            },
            babel_import_kernel_routes: engines.babel && cfg.babel_import_kernel_routes,
            babel_import_filter: engines
                .babel
                .then(|| cfg.babel_import_filter.clone())
                .flatten(),
            babel_export_filter: engines
                .babel
                .then(|| cfg.babel_export_filter.clone())
                .flatten(),
            babel_filter_bodies: if engines.babel {
                (
                    cfg.babel_import_filter
                        .as_deref()
                        .and_then(|n| Self::filter_body(cfg, n)),
                    cfg.babel_export_filter
                        .as_deref()
                        .and_then(|n| Self::filter_body(cfg, n)),
                )
            } else {
                (None, None)
            },
            labeled_networks: if engines.bgp {
                cfg.labeled_networks.clone()
            } else {
                Vec::new()
            },
            ospf_version: if engines.ospf {
                cfg.ospf_version.clone()
            } else {
                String::new()
            },
        }
    }

    /// Snapshot the startup file's own surface: a file-only parse
    /// seeded with the running identity, the same parse shape
    /// [`crate::daemon_ldp::ldp_static_surface_of_file`] uses, so a
    /// CLI flag that set a key never enters the comparison and
    /// cannot raise a false "requires a restart" against a file that
    /// does not mention the key. `None` - reporting disabled - when
    /// the daemon carries no file or the re-parse fails (the file
    /// parsed at startup through the same loader, so a failure here
    /// is an I/O race, not a config problem; the reload itself
    /// reports the same failure loudly a moment later).
    pub(crate) fn of_file(
        path: &str,
        dialect: Option<&str>,
        identity: &ReloadIdentity,
        engines: SurfaceEngines,
    ) -> Option<Self> {
        let forced = match dialect {
            Some(name) => match crate::compat::Dialect::from_flag(name) {
                Ok(d) => Some(d),
                Err(_) => return None,
            },
            None => None,
        };
        let mut fresh = DaemonConfig::with_defaults();
        // The running identity rides the parse (the file still
        // overrides every field it carries) - without the seed a
        // flag-started daemon would parse its own file as a
        // default-identity config and `finalize` would refuse a
        // snapshot for a field the file never mentions.
        identity.seed(&mut fresh);
        crate::daemon_config::load_config_file(
            path,
            forced,
            &mut fresh,
            crate::compat::TomlLoad::Reject,
        )
        .ok()?;
        Some(Self::of(&fresh, engines))
    }
}

/// Restart-required lines for the daemon-owned groups a reload does
/// not re-apply, one line per moved group. A steady-state reload
/// over an unedited file compares equal and stays quiet - the same
/// discipline every other reload diff keeps.
pub(crate) fn static_surface_lines(
    fresh: &DaemonStaticSurface,
    base: &DaemonStaticSurface,
) -> Vec<String> {
    let mut out = Vec::new();
    if fresh.api_socket != base.api_socket {
        out.push("daemon: api_socket changes require a restart (the runtime API listener)".into());
    }
    if fresh.metrics_addr != base.metrics_addr {
        out.push("daemon: metrics_addr changes require a restart (the metrics endpoint)".into());
    }
    // The kernel mirror: the netlink table's lifetime is the
    // process's, the export filter is compiled at mirror spawn and
    // the preferred source is fixed at spawn. A body edit under the
    // same filter name counts as a filter change - the mirror holds
    // the definition it compiled at spawn and nothing re-compiles it,
    // so the surface compares the resolved body beside the name. The
    // preferred-source pair only matters while a mirror runs, so a
    // change where neither side enables the kernel install is not a
    // mirror edit.
    let mirror_on = base.install_kernel || fresh.install_kernel;
    let prefsrc_moved =
        mirror_on && (fresh.prefsrc_v4 != base.prefsrc_v4 || fresh.prefsrc_v6 != base.prefsrc_v6);
    let filter_moved = fresh.kernel_export_filter != base.kernel_export_filter
        || fresh.kernel_export_filter_body != base.kernel_export_filter_body;
    if fresh.install_kernel != base.install_kernel || filter_moved || prefsrc_moved {
        out.push(
            "daemon: kernel mirror changes require a restart \
             (install_kernel, export_filter, preferred source)"
                .into(),
        );
    }
    if fresh.bmp_target != base.bmp_target {
        out.push("daemon: bmp_target changes require a restart (the BMP sender)".into());
    }
    if fresh.user != base.user || fresh.group != base.group {
        out.push(
            "daemon: privilege-drop changes require a restart \
             (user / group; dropped once at boot)"
                .into(),
        );
    }
    if fresh.protocol_set != base.protocol_set {
        out.push(
            "daemon: protocol / protocols changes require a restart \
             (the protocol set)"
                .into(),
        );
    }
    if fresh.redistributes != base.redistributes || fresh.aggregates != base.aggregates {
        out.push(
            "daemon: redistribute / aggregate changes require a restart \
             (installed once at startup)"
                .into(),
        );
    }
    if fresh.babel_import_kernel_routes != base.babel_import_kernel_routes {
        out.push(
            "daemon: babel import_kernel_routes change requires a restart \
             (read once by the startup connected-route import)"
                .into(),
        );
    }
    // The Babel engine's filters: the import hook is pushed onto the
    // router's chain once and the announce loop captures the export
    // filter at startup, so a name OR body change needs the restart
    // (the same spawn-time-compile contract the kernel mirror's
    // filter follows).
    if fresh.babel_import_filter != base.babel_import_filter
        || fresh.babel_export_filter != base.babel_export_filter
        || fresh.babel_filter_bodies != base.babel_filter_bodies
    {
        out.push(
            "daemon: babel import_filter / export_filter changes require a restart \
             (the engine compiles both once, at startup)"
                .into(),
        );
    }
    if fresh.labeled_networks != base.labeled_networks {
        out.push(
            "daemon: labeled_networks changes require a restart \
             (originated once at startup)"
                .into(),
        );
    }
    if fresh.ospf_version != base.ospf_version {
        out.push(
            "daemon: ospf_version change requires a restart \
             (the OSPF engine version)"
                .into(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn surface() -> DaemonStaticSurface {
        DaemonStaticSurface {
            api_socket: Some("/run/lr/api.sock".into()),
            metrics_addr: Some("127.0.0.1:9119".into()),
            install_kernel: true,
            kernel_export_filter: Some("kernel-out".into()),
            kernel_export_filter_body: Some(
                "FilterSpec { name: Some(\"kernel-out\"), body: Some(\"if ...\") }".into(),
            ),
            prefsrc_v4: Some("192.0.2.1".into()),
            prefsrc_v6: None,
            bmp_target: Some("198.51.100.10:1790".into()),
            user: Some("lr".into()),
            group: None,
            protocol_set: vec!["bgp".into()],
            redistributes: Vec::new(),
            aggregates: Vec::new(),
            babel_import_kernel_routes: false,
            babel_import_filter: None,
            babel_export_filter: None,
            babel_filter_bodies: (None, None),
            labeled_networks: Vec::new(),
            ospf_version: "v2".into(),
        }
    }

    /// A steady-state reload over an identical surface stays quiet.
    #[test]
    fn an_unchanged_surface_reports_nothing() {
        let base = surface();
        assert!(static_surface_lines(&base, &base).is_empty());
    }

    /// A body edit under the same `export_filter` name is a filter
    /// change: the mirror holds the definition it compiled at spawn
    /// and nothing re-compiles it, so the surface must not let the
    /// edit pass as "the name did not move".
    #[test]
    fn a_kernel_filter_body_edit_reports_a_restart() {
        let base = surface();
        let mut fresh = base.clone();
        fresh.kernel_export_filter_body =
            Some("FilterSpec { name: Some(\"kernel-out\"), body: Some(\"if ... else\") }".into());
        let lines = static_surface_lines(&fresh, &base);
        assert_eq!(lines.len(), 1, "one group: {lines:?}");
        assert!(
            lines[0].contains("kernel mirror changes require a restart"),
            "the line names the mirror group: {lines:?}"
        );
    }

    /// A Babel filter name or body change reports the restart the
    /// engine's startup compile needs - and a BGP-only daemon, whose
    /// engines flag zeroes the pair, never sees the keys.
    #[test]
    fn babel_filter_changes_report_a_restart() {
        let base = surface();
        let mut fresh = base.clone();
        fresh.babel_import_filter = Some("babel-in".into());
        fresh.babel_filter_bodies = (
            Some("FilterSpec { name: Some(\"babel-in\"), body: Some(\"if ...\") }".into()),
            None,
        );
        let lines = static_surface_lines(&fresh, &base);
        assert_eq!(lines.len(), 1, "one group: {lines:?}");
        assert!(
            lines[0].contains("babel import_filter / export_filter changes require a restart"),
            "the line names the engine filters: {lines:?}"
        );
        // A body edit under the same name counts too - the engine
        // compiled the startup body.
        let mut body_edit = base.clone();
        body_edit.babel_import_filter = Some("babel-in".into());
        body_edit.babel_filter_bodies = (
            Some("FilterSpec { name: Some(\"babel-in\"), body: Some(\"if ...\") }".into()),
            None,
        );
        let mut body_moved = body_edit.clone();
        body_moved.babel_filter_bodies = (
            Some("FilterSpec { name: Some(\"babel-in\"), body: Some(\"if ... else\") }".into()),
            None,
        );
        assert_eq!(
            static_surface_lines(&body_moved, &body_edit).len(),
            1,
            "a body edit under the same name reports"
        );
    }

    /// The `[shutdown]` receipt names every moved key and stays quiet
    /// over an unchanged block - the shape the shared reload path and
    /// the standalone daemons both report.
    #[test]
    fn shutdown_surface_names_each_moved_key() {
        let base = ShutdownSurface {
            mode: "immediate".into(),
            drain_rate: 50,
            max_wait: 60,
        };
        assert!(base.moved_lines(&base).is_empty(), "unchanged stays quiet");
        let fresh = ShutdownSurface {
            mode: "drain".into(),
            drain_rate: 75,
            max_wait: 90,
        };
        let lines = base.moved_lines(&fresh);
        assert_eq!(lines.len(), 1, "one receipt line: {lines:?}");
        assert!(
            lines[0].contains("mode immediate -> drain")
                && lines[0].contains("drain-rate 50/s -> 75/s")
                && lines[0].contains("max-wait 60s -> 90s")
                && lines[0].contains("restart required to apply"),
            "every moved key is named: {lines:?}"
        );
    }

    /// Each moved group answers with exactly one line naming the
    /// surface and the remedy.
    #[test]
    fn every_moved_group_reports_one_line() {
        let base = surface();
        let mut fresh = base.clone();
        fresh.metrics_addr = Some("127.0.0.1:9120".into());
        fresh.api_socket = Some("/run/lr/api2.sock".into());
        fresh.bmp_target = Some("198.51.100.11:1790".into());
        fresh.user = None;
        let lines = static_surface_lines(&fresh, &base);
        assert_eq!(
            lines,
            vec![
                "daemon: api_socket changes require a restart (the runtime API listener)"
                    .to_string(),
                "daemon: metrics_addr changes require a restart (the metrics endpoint)".to_string(),
                "daemon: bmp_target changes require a restart (the BMP sender)".to_string(),
                "daemon: privilege-drop changes require a restart \
                 (user / group; dropped once at boot)"
                    .to_string(),
            ]
        );
    }

    /// The kernel-mirror group covers the install toggle, the export
    /// filter and the preferred source; a preferred-source move on a
    /// mirror-less daemon is not a mirror edit (the pair only matters
    /// while a mirror runs).
    #[test]
    fn the_kernel_mirror_group_and_the_mirrorless_prefsrc_case() {
        let base = surface();
        let mut fresh = base.clone();
        fresh.kernel_export_filter = None;
        fresh.prefsrc_v6 = Some("2001:db8::1".into());
        let lines = static_surface_lines(&fresh, &base);
        assert_eq!(lines.len(), 1, "one group, one line: {lines:?}");
        assert!(lines[0].contains("kernel mirror changes require a restart"));

        let mut off = base.clone();
        off.install_kernel = false;
        let mut off_fresh = off.clone();
        off_fresh.prefsrc_v4 = Some("192.0.2.254".into());
        assert!(
            static_surface_lines(&off_fresh, &off).is_empty(),
            "no mirror runs: a preferred-source edit is not a mirror line"
        );

        // The install toggle itself always reports - the mirror's
        // lifetime is the process's.
        let mut on_fresh = off.clone();
        on_fresh.install_kernel = true;
        let lines = static_surface_lines(&on_fresh, &off);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("kernel mirror changes require a restart"));
    }

    /// `with_bmp = false` zeroes the BMP field on both parses, so a
    /// daemon without a BGP engine stays quiet over a file that
    /// carries the key (the engine that would consume it is not
    /// running).
    #[test]
    fn without_bmp_the_field_stays_out_of_the_comparison() {
        let mut cfg = crate::daemon_config::DaemonConfig::with_defaults();
        cfg.bmp_target = Some("198.51.100.10:1790".into());
        // Both sides parse through the empty engine set: the field
        // reads None on both, so the key never enters the diff.
        let none = SurfaceEngines::default();
        let base = DaemonStaticSurface::of(&cfg, none);
        let fresh = DaemonStaticSurface::of(&cfg, none);
        assert_eq!(base.bmp_target, None);
        assert!(static_surface_lines(&fresh, &base).is_empty());
        // With a BGP engine, the same pair keeps the target; moving
        // it reports: the BMP sender the BGP engine owns would need
        // the fresh target.
        let bgp = SurfaceEngines {
            bgp: true,
            ..Default::default()
        };
        let base = DaemonStaticSurface::of(&cfg, bgp);
        let fresh = DaemonStaticSurface::of(&cfg, bgp);
        assert_eq!(base.bmp_target.as_deref(), Some("198.51.100.10:1790"));
        assert!(static_surface_lines(&fresh, &base).is_empty());
        let mut moved = fresh;
        moved.bmp_target = Some("198.51.100.11:1790".into());
        let lines = static_surface_lines(&moved, &base);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("bmp_target changes require a restart"));
    }

    /// Startup-only sections report one restart-required line per
    /// moved group, and stay out of the comparison on a daemon whose
    /// running engines never read them.
    #[test]
    fn startup_only_sections_report_and_are_engine_gated() {
        let mut cfg = crate::daemon_config::DaemonConfig::with_defaults();
        cfg.protocol = "bgp,ospf,babel".into();
        cfg.protocol_explicit = true;
        cfg.labeled_networks = vec!["203.0.113.0/24 100".into()];
        cfg.babel_import_kernel_routes = true;
        cfg.ospf_version = "v2".into();
        let engines = SurfaceEngines::from_protocols(&["bgp", "ospf", "babel"]);
        let base = DaemonStaticSurface::of(&cfg, engines);
        assert_eq!(base.protocol_set, vec!["bgp", "ospf", "babel"]);
        assert_eq!(base.labeled_networks.len(), 1);
        assert!(base.babel_import_kernel_routes);
        assert_eq!(base.ospf_version, "v2");

        let mut moved = cfg.clone();
        moved.protocol = "bgp,ospf".into();
        moved.labeled_networks.clear();
        moved.babel_import_kernel_routes = false;
        moved.ospf_version = "v3".into();
        moved
            .redistributes
            .push(crate::daemon_config::RedistributeSpec {
                source: Some("static".into()),
                target: Some("bgp".into()),
                ..Default::default()
            });
        cfg.aggregates.push(crate::daemon_config::AggregateSpec {
            prefix: Some("198.51.100.0/24".into()),
            ..Default::default()
        });
        let fresh = DaemonStaticSurface::of(&moved, engines);
        let lines = static_surface_lines(&fresh, &base);
        for needle in [
            "protocol / protocols changes require a restart",
            "redistribute / aggregate changes require a restart",
            "babel import_kernel_routes change requires a restart",
            "labeled_networks changes require a restart",
            "ospf_version change requires a restart",
        ] {
            assert!(
                lines.iter().any(|l| l.contains(needle)),
                "missing '{needle}': {lines:?}"
            );
        }

        // An LDP daemon reads none of the engine-specific sections:
        // the same file edits report only the protocol-set change.
        let ldp = SurfaceEngines::from_protocols(&["ldp"]);
        let base = DaemonStaticSurface::of(&cfg, ldp);
        let fresh = DaemonStaticSurface::of(&moved, ldp);
        let lines = static_surface_lines(&fresh, &base);
        assert_eq!(
            lines,
            vec![
                "daemon: protocol / protocols changes require a restart (the protocol set)"
                    .to_string()
            ],
            "no engine consumes the gated keys on LDP"
        );
    }

    /// The file-only parse reads the file's own values: a surface
    /// taken from the merged startup config (a CLI flag that set a
    /// key) never enters the comparison, so it cannot raise a false
    /// restart line against a file that does not mention the key.
    #[test]
    fn the_file_only_parse_ignores_flag_seeded_values() {
        let dir = std::env::temp_dir();
        let path = dir.join("lr_static_surface_flag.lr");
        let text = concat!(
            "protocol bgp;\n",
            "bgp {\n",
            "    local_as 64512;\n",
            "    peer_as 64513;\n",
            "    router_id 192.0.2.1;\n",
            "    networks [203.0.113.0/24];\n",
            "}\n",
            "metrics_addr \"127.0.0.1:9119\";\n",
        );
        std::fs::write(&path, text).unwrap();
        let identity = ReloadIdentity {
            protocol: "bgp".into(),
            router_id: "192.0.2.1".into(),
            local_as: 64512,
            ospf_version: "v2".into(),
            labeled_networks: Vec::new(),
            mrt_feed: None,
            mrt_feed_cap: 0,
            shutdown_mode: "immediate".into(),
            shutdown_drain_rate_per_sec: 50,
            shutdown_drain_max_wait_secs: 600,
        };
        let engines = SurfaceEngines::from_protocols(&["bgp"]);
        let base = DaemonStaticSurface::of_file(path.to_str().unwrap(), None, &identity, engines)
            .expect("the minimal bgp file parses");
        // The startup config ran with a flag-provided api socket; the
        // file mentions only the metrics address. The snapshot carries
        // the file's values, not the flags'.
        assert_eq!(base.metrics_addr.as_deref(), Some("127.0.0.1:9119"));
        assert_eq!(
            base.api_socket, None,
            "the flag never enters the file parse"
        );
        let mut fresh = base.clone();
        fresh.metrics_addr = None;
        let lines = static_surface_lines(&fresh, &base);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("metrics_addr changes require a restart"));
        let _ = std::fs::remove_file(&path);
    }

    /// The file-only parse carries the running protocol set when the
    /// file omits the key, and reflects a file edit that spells it -
    /// so a protocol-set change answers with a restart line.
    #[test]
    fn the_file_only_parse_diffs_a_spelled_protocol_set() {
        let dir = std::env::temp_dir();
        let path = dir.join("lr_static_surface_protocol.lr");
        let identity = ReloadIdentity {
            protocol: "bgp,ospf".into(),
            router_id: "192.0.2.1".into(),
            local_as: 64512,
            ospf_version: "v2".into(),
            labeled_networks: Vec::new(),
            mrt_feed: None,
            mrt_feed_cap: 0,
            shutdown_mode: "immediate".into(),
            shutdown_drain_rate_per_sec: 50,
            shutdown_drain_max_wait_secs: 600,
        };
        let engines = SurfaceEngines::from_protocols(&["bgp", "ospf"]);
        std::fs::write(
            &path,
            concat!(
                "bgp {\n",
                "    local_as 64512;\n",
                "    peer_as 64513;\n",
                "    router_id 192.0.2.1;\n",
                "    networks [203.0.113.0/24];\n",
                "}\n",
                "ospf {\n",
                "    interface \"lo\" {\n",
                "        area 0;\n",
                "    }\n",
                "}\n",
            ),
        )
        .unwrap();
        let base = DaemonStaticSurface::of_file(path.to_str().unwrap(), None, &identity, engines)
            .expect("the file parses");
        assert_eq!(base.protocol_set, vec!["bgp", "ospf"]);

        // The file now spells a narrower set: the snapshot parse
        // overwrites the seed and the diff reports the restart.
        std::fs::write(
            &path,
            concat!(
                "protocol \"bgp\";\n",
                "bgp {\n",
                "    local_as 64512;\n",
                "    peer_as 64513;\n",
                "    router_id 192.0.2.1;\n",
                "    networks [203.0.113.0/24];\n",
                "}\n",
            ),
        )
        .unwrap();
        let fresh = DaemonStaticSurface::of_file(path.to_str().unwrap(), None, &identity, engines)
            .expect("the edited file parses");
        assert_eq!(fresh.protocol_set, vec!["bgp"]);
        let lines = static_surface_lines(&fresh, &base);
        assert_eq!(lines.len(), 1, "one group: {lines:?}");
        assert!(lines[0].contains("protocol / protocols changes require a restart"));
        let _ = std::fs::remove_file(&path);
    }
}

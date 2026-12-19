//! The daemon-owned surfaces no engine reload re-applies.
//!
//! Every daemon mode spawns a fixed set of management surfaces at
//! boot: the runtime API listener (`api_socket`), the metrics
//! endpoint (`metrics_addr`), the kernel mirror (`install_kernel` +
//! `kernel { export_filter }`, the preferred source it
//! stamps), the BMP sender (`bmp_target`, where a BGP engine runs)
//! and the privilege drop (`user` / `group`). A SIGHUP reload swaps
//! none of them — their sockets, threads and netlink handles are
//! owned by the threads that spawned them.
//!
//! The reload paths used to leave that gap silent: an operator who
//! edited `[metrics]` saw a "no network changes" reload that changed
//! nothing. This module gives each daemon's reload report the same
//! honesty contract the protocol surfaces already follow
//! ([`crate::daemon_ldp::LdpStaticSurface`], the OSPF identity
//! snapshot): the daemon snapshots the startup file's own surface at
//! boot — a file-only parse, so a CLI flag that set a key never
//! enters the comparison — and every reload diffs the fresh parse
//! against the snapshot, reporting one restart-required line per
//! moved group instead of applying nothing in silence.

use crate::daemon_config::DaemonConfig;

/// The daemon-owned configuration a reload does not re-apply, as one
/// comparable snapshot. `bmp_target` rides the surface only where a
/// BGP engine runs — the BMP sender is spawned by the BGP engine, so
/// a babel-only daemon comparing it would report a key that was never
/// consumed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct DaemonStaticSurface {
    /// `api_socket` — the runtime API Unix socket path (0600).
    pub(crate) api_socket: Option<String>,
    /// `metrics_addr` — the Prometheus endpoint listener.
    pub(crate) metrics_addr: Option<String>,
    /// `install_kernel` — the netlink mirror's lifetime.
    pub(crate) install_kernel: bool,
    /// `kernel { export_filter }` — the filter compiled at mirror
    /// spawn (the name, not the body: a body edit changes the
    /// referenced `[[filter]]`, which the policy reload re-compiles
    /// and re-applies through the mirror's next install).
    pub(crate) kernel_export_filter: Option<String>,
    /// The preferred source the mirror stamps (the global
    /// `local_address`, `local_address_v6` pair — `KernelPrefsrc`).
    /// Only meaningful while the mirror runs, so a comparison where
    /// neither side sets `install_kernel` skips the pair.
    pub(crate) prefsrc_v4: Option<String>,
    pub(crate) prefsrc_v6: Option<String>,
    /// `bmp_target` — the BMP sender's monitoring station.
    pub(crate) bmp_target: Option<String>,
    /// `user` / `group` — the privilege drop, applied once at boot.
    pub(crate) user: Option<String>,
    pub(crate) group: Option<String>,
}

impl DaemonStaticSurface {
    /// Read the surface off a parsed config. `with_bmp` is `true`
    /// where the daemon spawns the BMP sender (a BGP engine in the
    /// protocol set); both the snapshot and the fresh parse of one
    /// daemon must pass the same flag or the comparison would see a
    /// key appear from nowhere.
    pub(crate) fn of(cfg: &DaemonConfig, with_bmp: bool) -> Self {
        Self {
            api_socket: cfg.api_socket.clone(),
            metrics_addr: cfg.metrics_addr.clone(),
            install_kernel: cfg.install_kernel,
            kernel_export_filter: cfg.kernel_export_filter.clone(),
            prefsrc_v4: cfg.local_address.clone(),
            prefsrc_v6: cfg.local_address_v6.clone(),
            bmp_target: with_bmp.then(|| cfg.bmp_target.clone()).flatten(),
            user: cfg.user.clone(),
            group: cfg.group.clone(),
        }
    }

    /// Snapshot the startup file's own surface: a file-only parse
    /// seeded with the running identity, the same parse shape
    /// [`crate::daemon_ldp::ldp_static_surface_of_file`] uses, so a
    /// CLI flag that set a key never enters the comparison and
    /// cannot raise a false "requires a restart" against a file that
    /// does not mention the key. `None` — reporting disabled — when
    /// the daemon carries no file or the re-parse fails (the file
    /// parsed at startup through the same loader, so a failure here
    /// is an I/O race, not a config problem; the reload itself
    /// reports the same failure loudly a moment later).
    pub(crate) fn of_file(
        path: &str,
        dialect: Option<&str>,
        protocol: &str,
        router_id: &str,
        local_as: u32,
        with_bmp: bool,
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
        // overrides every field it carries) — without the seed a
        // flag-started daemon would parse its own file as a
        // default-identity config and `finalize` would refuse a
        // snapshot for a field the file never mentions.
        fresh.protocol = protocol.to_string();
        fresh.protocol_explicit = true;
        fresh.router_id = router_id.to_string();
        fresh.local_as = local_as;
        crate::daemon_config::load_config_file(
            path,
            forced,
            &mut fresh,
            crate::compat::TomlLoad::Reject,
        )
        .ok()?;
        Some(Self::of(&fresh, with_bmp))
    }
}

/// Restart-required lines for the daemon-owned groups a reload does
/// not re-apply, one line per moved group. A steady-state reload
/// over an unedited file compares equal and stays quiet — the same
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
    // the preferred source is fixed at spawn. The preferred-source
    // pair only matters while a mirror runs, so a change where
    // neither side enables the kernel install is not a mirror edit.
    let mirror_on = base.install_kernel || fresh.install_kernel;
    let prefsrc_moved =
        mirror_on && (fresh.prefsrc_v4 != base.prefsrc_v4 || fresh.prefsrc_v6 != base.prefsrc_v6);
    if fresh.install_kernel != base.install_kernel
        || fresh.kernel_export_filter != base.kernel_export_filter
        || prefsrc_moved
    {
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
            prefsrc_v4: Some("192.0.2.1".into()),
            prefsrc_v6: None,
            bmp_target: Some("198.51.100.10:1790".into()),
            user: Some("lr".into()),
            group: None,
        }
    }

    /// A steady-state reload over an identical surface stays quiet.
    #[test]
    fn an_unchanged_surface_reports_nothing() {
        let base = surface();
        assert!(static_surface_lines(&base, &base).is_empty());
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

        // The install toggle itself always reports — the mirror's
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
        // Both sides parse through `of(…, false)`: the field reads
        // None on both, so the key never enters the diff.
        let base = DaemonStaticSurface::of(&cfg, false);
        let fresh = DaemonStaticSurface::of(&cfg, false);
        assert_eq!(base.bmp_target, None);
        assert!(static_surface_lines(&fresh, &base).is_empty());
        // With the flag on, the same pair reports: the BMP sender the
        // BGP engine owns would need the fresh target.
        let base = DaemonStaticSurface::of(&cfg, true);
        let fresh = DaemonStaticSurface::of(&cfg, true);
        assert_eq!(base.bmp_target.as_deref(), Some("198.51.100.10:1790"));
        assert!(static_surface_lines(&fresh, &base).is_empty());
        let mut moved = fresh;
        moved.bmp_target = Some("198.51.100.11:1790".into());
        let lines = static_surface_lines(&moved, &base);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("bmp_target changes require a restart"));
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
        let base = DaemonStaticSurface::of_file(
            path.to_str().unwrap(),
            None,
            "bgp",
            "192.0.2.1",
            64512,
            true,
        )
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
}

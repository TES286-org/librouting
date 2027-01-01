//! Cross-module process introspection - RSS / virtual size and
//! future per-platform counters shared by `show ...` (operator
//! visibility) and `/metrics` (Prometheus scraping).
//!
//! Lives in `lr-cli` (not a separate crate) because the data is
//! only meaningful for the daemon process; library embedders that
//! never run a daemon do not need it. The module is platform-split
//! at the function level: `process_memory()` reads `/proc/self/status`
//! on Linux and returns `unknown()` on every other target, matching
//! BIRD's `show memory` stance on platforms without a discoverable
//! value.
//!
//! The shape is `Option<u64>` rather than `u64` so a metrics scraper
//! can omit a series entirely on platforms that cannot report it
//! (Prometheus' text exposition format treats a missing gauge as "no
//! data" - better than a misleading `0`).

/// Process memory snapshot.
///
/// Fields are `Option<u64>` so a metric renderer can omit a series
/// entirely when the platform cannot report it (matches BIRD's
/// `show memory` "not available" stance).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessMemory {
    /// Resident set size in bytes (`VmRSS` on Linux; the same field
    /// `top` / `ps` report). `None` when not discoverable.
    pub rss_bytes: Option<u64>,
    /// Virtual memory size in bytes (`VmSize` on Linux). `None` when
    /// not discoverable.
    pub vsize_bytes: Option<u64>,
}

impl ProcessMemory {
    /// A snapshot with both fields `None` - the value platforms without
    /// a discoverable source return.
    pub fn unknown() -> Self {
        Self {
            rss_bytes: None,
            vsize_bytes: None,
        }
    }
}

/// Read the process's resident and virtual memory sizes.
///
/// On Linux, reads `/proc/self/status` for the `VmRSS:` and
/// `VmSize:` lines (the same fields `top` and `ps` report). On
/// every other target, both fields are `None` - BIRD's `show
/// memory` does the same on platforms without a discoverable value.
pub fn process_memory() -> ProcessMemory {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
            let mut rss_kb: Option<u64> = None;
            let mut vsize_kb: Option<u64> = None;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    rss_kb = parse_kb(rest);
                } else if let Some(rest) = line.strip_prefix("VmSize:") {
                    vsize_kb = parse_kb(rest);
                }
                if rss_kb.is_some() && vsize_kb.is_some() {
                    break;
                }
            }
            return ProcessMemory {
                rss_bytes: rss_kb.map(|kb| kb * 1024),
                vsize_bytes: vsize_kb.map(|kb| kb * 1024),
            };
        }
        ProcessMemory::unknown()
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProcessMemory::unknown()
    }
}

/// Parse the `VmRSS:\t   1234 kB` form out of `/proc/self/status`.
/// Returns `None` when the field does not parse as a number (the
/// kernel format is stable, but defensive parsing is cheap).
///
/// Linux-only: lives behind the same `#[cfg(target_os = "linux")]`
/// gate as the only caller (`process_memory`) so non-Linux builds
/// (macOS, Windows) do not see the function and the `dead_code` lint
/// stays clean under `-D warnings`.
#[cfg(target_os = "linux")]
fn parse_kb(rest: &str) -> Option<u64> {
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

/// Format a memory byte count for human-facing output: `None` ->
/// the string `unknown` (BIRD parity for "no value available");
/// `Some(n)` -> the integer. Prometheus exposition uses the raw
/// integer and never calls this - it is here for the `show memory`
/// and `show status` renderers that share the data.
pub fn fmt_bytes(value: Option<u64>) -> String {
    match value {
        Some(n) => n.to_string(),
        None => "unknown".to_string(),
    }
}

// `extern "C"` shim around the libc `gethostname(2)` call. Declared
// directly instead of pulling in the `libc` crate, the same posture
// `daemon_roa_loader` takes for `kill(2)` - two declarations are the
// entire surface this module needs.
#[cfg(unix)]
#[link(name = "c")]
extern "C" {
    #[link_name = "gethostname"]
    fn gethostname_c(name: *mut std::ffi::c_char, len: usize) -> i32;
}

/// The host's own name, for the BMP Initiation message's sysName
/// (RFC 7854 section 4.4: "an ASCII string whose value MUST be set to
/// be equal to the value of the sysName MIB-II object"). Reads
/// `gethostname(2)` on Unix and the `COMPUTERNAME` variable on
/// Windows; every failure, and a name no BMP collector can use,
/// degrades to the literal `unknown` rather than an empty string (the
/// Information Length field would carry the emptiness either way, but
/// a named value is easier to grep for on the station side).
pub fn os_hostname() -> String {
    #[cfg(unix)]
    {
        // HOST_NAME_MAX is 64 on Linux and at most 255 elsewhere
        // (POSIX section 2.3.4 limits); 256 leaves room for the NUL.
        let mut buf = [0u8; 256];
        let rc = unsafe { gethostname_c(buf.as_mut_ptr().cast(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let name = String::from_utf8_lossy(&buf[..end]).into_owned();
            if !name.is_empty() {
                return name;
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(name) = std::env::var("COMPUTERNAME") {
            if !name.is_empty() {
                return name;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {}
    "unknown".to_string()
}

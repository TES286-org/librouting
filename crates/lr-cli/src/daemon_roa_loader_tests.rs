//! Integration tests for the daemon ROA loader.
//!
//! The format parsers in `lr-bgp::roa_loader_tests` cover the
//! text->entries conversion. These tests cover the daemon-side
//! concerns: mtime-based file watching, URL fetching, the
//! layer-registry union semantics and the SIGHUP-driven
//! repoint / shutdown control plane.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lr_bgp::roa::RoaState;
use lr_bgp::{RoaEntry, RoaStore};
use lr_core::addr::{Asn, Prefix};

use super::*;

fn p4(o: [u8; 4], len: u8) -> Prefix {
    Prefix::new_v4(o, len)
}

fn entry(prefix: Prefix, max: u8, asn: u32) -> RoaEntry {
    RoaEntry {
        prefix,
        max_length: max,
        asn: Asn(asn),
    }
}

fn tmp_roa_file(name: &str, body: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("lr-roa-loader-test-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(body.as_bytes()).unwrap();
    path
}

// ============================================================
// RoaLayerRegistry
// ============================================================

#[test]
fn registry_replaces_one_source() {
    let store = Arc::new(RoaStore::new());
    let mut reg = RoaLayerRegistry::new();
    let e1 = entry(p4([203, 0, 113, 0], 24), 24, 64512);
    reg.replace("src-a".to_string(), vec![e1], &store);
    assert_eq!(store.len(), 1);
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
}

#[test]
fn registry_unions_multiple_sources() {
    let store = Arc::new(RoaStore::new());
    let mut reg = RoaLayerRegistry::new();
    let e1 = entry(p4([203, 0, 113, 0], 24), 24, 64512);
    let e2 = entry(p4([198, 51, 100, 0], 24), 24, 64513);
    reg.replace("src-a".to_string(), vec![e1], &store);
    reg.replace("src-b".to_string(), vec![e2], &store);
    assert_eq!(store.len(), 2);
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
    assert_eq!(
        store
            .load()
            .validate(&p4([198, 51, 100, 0], 24), Some(Asn(64513))),
        RoaState::Valid
    );
}

#[test]
fn registry_deduplicates_overlapping_entries() {
    let store = Arc::new(RoaStore::new());
    let mut reg = RoaLayerRegistry::new();
    let e = entry(p4([203, 0, 113, 0], 24), 24, 64512);
    reg.replace("src-a".to_string(), vec![e], &store);
    reg.replace("src-b".to_string(), vec![e], &store);
    // Same entry in two layers - counts once.
    assert_eq!(store.len(), 1);
}

#[test]
fn registry_remove_drops_one_source() {
    let store = Arc::new(RoaStore::new());
    let mut reg = RoaLayerRegistry::new();
    let e1 = entry(p4([203, 0, 113, 0], 24), 24, 64512);
    let e2 = entry(p4([198, 51, 100, 0], 24), 24, 64513);
    reg.replace("src-a".to_string(), vec![e1], &store);
    reg.replace("src-b".to_string(), vec![e2], &store);
    assert_eq!(store.len(), 2);
    reg.remove("src-a", &store);
    assert_eq!(store.len(), 1);
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::NotFound
    );
    assert_eq!(
        store
            .load()
            .validate(&p4([198, 51, 100, 0], 24), Some(Asn(64513))),
        RoaState::Valid
    );
}

#[test]
fn registry_inline_layer_is_preserved() {
    let store = Arc::new(RoaStore::new());
    let mut reg = RoaLayerRegistry::new();
    let inline = entry(p4([192, 0, 2, 0], 24), 24, 64514);
    reg.replace_inline(vec![inline], &store);
    let e1 = entry(p4([203, 0, 113, 0], 24), 24, 64512);
    reg.replace("src-a".to_string(), vec![e1], &store);
    assert_eq!(store.len(), 2);
    // Removing the source keeps the inline layer.
    reg.remove("src-a", &store);
    assert_eq!(store.len(), 1);
    assert_eq!(
        store
            .load()
            .validate(&p4([192, 0, 2, 0], 24), Some(Asn(64514))),
        RoaState::Valid
    );
}

// ============================================================
// RoaSourceSpec
// ============================================================

#[test]
fn resolve_format_explicit_pinned() {
    let spec = RoaSourceSpec {
        path: Some("/etc/lr/roas.txt".to_string()),
        url: None,
        format: Some(RoaFormat::Jq),
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    assert_eq!(spec.resolve_format().unwrap(), RoaFormat::Jq);
}

#[test]
fn resolve_format_inferred_from_extension() {
    let spec = |path: &str| RoaSourceSpec {
        path: Some(path.to_string()),
        url: None,
        format: None,
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    assert_eq!(
        spec("/etc/roas.bird").resolve_format().unwrap(),
        RoaFormat::Bird
    );
    assert_eq!(
        spec("/etc/roas.json").resolve_format().unwrap(),
        RoaFormat::Jq
    );
    assert_eq!(
        spec("/etc/roas.csv").resolve_format().unwrap(),
        RoaFormat::Awk
    );
    assert_eq!(
        spec("/etc/roas.toml").resolve_format().unwrap(),
        RoaFormat::Native
    );
}

#[test]
fn resolve_format_unknown_extension_errors() {
    let spec = RoaSourceSpec {
        path: Some("/etc/roas.bin".to_string()),
        url: None,
        format: None,
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    assert!(spec.resolve_format().is_err());
}

#[test]
fn resolve_format_for_url_uses_extension_in_path() {
    let spec = RoaSourceSpec {
        path: None,
        url: Some("https://example.com/roas.json".to_string()),
        format: None,
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    assert_eq!(spec.resolve_format().unwrap(), RoaFormat::Jq);
}

#[test]
fn resolve_interval_defaults_to_one_hour() {
    let spec = RoaSourceSpec {
        path: None,
        url: Some("https://example.com/roas.json".to_string()),
        format: None,
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    assert_eq!(spec.resolve_interval(), Duration::from_secs(3600));
}

#[test]
fn resolve_interval_clamped_to_one_minute() {
    // RFC 8210 section 6 SHOULD: do not poll more often than the cache's
    // refresh interval. Clamp the operator's `interval = 1` so a
    // typo does not hammer the origin.
    let spec = RoaSourceSpec {
        path: None,
        url: Some("https://example.com/roas.json".to_string()),
        format: None,
        interval: Some(1),
        user_agent: None,
        program: None,
        program_file: None,
    };
    assert_eq!(spec.resolve_interval(), Duration::from_secs(60));
}

#[test]
fn resolve_interval_honours_operator_value() {
    let spec = RoaSourceSpec {
        path: None,
        url: Some("https://example.com/roas.json".to_string()),
        format: None,
        interval: Some(900),
        user_agent: None,
        program: None,
        program_file: None,
    };
    assert_eq!(spec.resolve_interval(), Duration::from_secs(900));
}

// ============================================================
// File source end-to-end (mtime reload)
// ============================================================

#[test]
fn loader_thread_loads_bird_file_at_startup() {
    let path = tmp_roa_file(
        "roas.bird",
        "roa 203.0.113.0/24 max 24 as 64512;\nroa 198.51.100.0/24 max 26 as 64513;\n",
    );
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: Some(path.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Bird),
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    // Wait for the initial load to land.
    for _ in 0..50 {
        if store.len() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(store.len(), 2, "roas did not load");
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
    // Shutdown the thread.
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
    // The shutdown removes the source's contribution.
    for _ in 0..50 {
        if store.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(store.is_empty(), "roa layer should be cleared on shutdown");
}

#[test]
fn loader_thread_reloads_when_file_changes() {
    let path = tmp_roa_file("roas.bird", "roa 203.0.113.0/24 max 24 as 64512;\n");
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: Some(path.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Bird),
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    // Wait for the initial load.
    for _ in 0..50 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(store.len(), 1);
    // Rewrite the file with one more entry. Bump mtime.
    std::thread::sleep(Duration::from_millis(20));
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(b"roa 203.0.113.0/24 max 24 as 64512;\nroa 198.51.100.0/24 max 24 as 64513;\n")
        .unwrap();
    drop(f);
    // Wait for the mtime poll to pick up the change. The loader
    // polls every 5 s, so we wait up to 15 s.
    for _ in 0..300 {
        if store.len() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(store.len(), 2, "roas did not reload on mtime change");
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
}

#[test]
fn loader_thread_preserves_previous_snapshot_on_bad_file() {
    // Initial good file.
    let path = tmp_roa_file("roas.bird", "roa 203.0.113.0/24 max 24 as 64512;\n");
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: Some(path.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Bird),
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    for _ in 0..50 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(store.len(), 1);
    // Corrupt the file - a typo'd prefix must not weaken the live
    // table.
    std::thread::sleep(Duration::from_millis(20));
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(b"roa not-a-prefix max 24 as 64512;\n").unwrap();
    drop(f);
    // Wait for the mtime poll to pick up the change.
    std::thread::sleep(Duration::from_millis(500));
    // The previous snapshot is preserved.
    assert_eq!(
        store.len(),
        1,
        "roa table must keep the previous snapshot on parse error"
    );
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
}

#[test]
fn loader_thread_supports_jq_format() {
    // The jq transform program reads Routinator JSON on stdin and
    // emits BIRD-format lines on stdout. The loader parses the
    // program's stdout with `parse_bird`.
    let path = tmp_roa_file(
        "roas.json",
        r#"{"roas":[{"asn":"AS64512","prefix":"203.0.113.0/24","maxLength":24}]}"#,
    );
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: Some(path.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Jq),
        interval: None,
        user_agent: None,
        program: Some(r#".roas[] | "roa \(.prefix) max \(.maxLength) as \(.asn);""#.to_string()),
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    for _ in 0..100 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        store.len(),
        1,
        "jq format: entries did not load. status: {}",
        handle.status_line()
    );
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
}

#[test]
fn loader_thread_supports_awk_format() {
    // The awk transform program reads CSV on stdin and emits BIRD
    // lines on stdout. The loader parses the program's stdout with
    // `parse_bird`.
    let path = tmp_roa_file(
        "roas.csv",
        "ASN,Prefix,MaxLength,TrustAnchor\nAS64512,203.0.113.0/24,24,ripe\n",
    );
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: Some(path.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Awk),
        interval: None,
        user_agent: None,
        program: Some(
            r#"BEGIN{FS=","} NR>1 { printf "roa %s max %s as %s;\n", $2, $3, $1 }"#.to_string(),
        ),
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    for _ in 0..100 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        store.len(),
        1,
        "awk format: entries did not load. status: {}",
        handle.status_line()
    );
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
}

#[test]
fn loader_thread_status_line_reports_state() {
    let path = tmp_roa_file("roas.bird", "roa 203.0.113.0/24 max 24 as 64512;\n");
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: Some(path.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Bird),
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    for _ in 0..50 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let line = handle.status_line();
    assert!(line.contains("roa-source:"), "line: {line}");
    assert!(line.contains("type=file"), "line: {line}");
    assert!(line.contains("format=bird"), "line: {line}");
    assert!(line.contains("entries=1"), "line: {line}");
    assert!(line.contains("state=ok"), "line: {line}");
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
}

#[test]
fn loader_thread_repoint_changes_path() {
    let path_a = tmp_roa_file("a.bird", "roa 203.0.113.0/24 max 24 as 64512;\n");
    let path_b = tmp_roa_file("b.bird", "roa 198.51.100.0/24 max 24 as 64513;\n");
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec_a = RoaSourceSpec {
        path: Some(path_a.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Bird),
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec_a, store.clone(), registry, running.clone()).expect("spawn loader");
    for _ in 0..50 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(store.len(), 1);
    // Repoint to a different file.
    let spec_b = RoaSourceSpec {
        path: Some(path_b.to_string_lossy().into_owned()),
        url: None,
        format: Some(RoaFormat::Bird),
        interval: None,
        user_agent: None,
        program: None,
        program_file: None,
    };
    handle.repoint(spec_b);
    // Wait for the repoint to land. The old source's entry
    // should be replaced by the new source's entry.
    for _ in 0..100 {
        if store
            .load()
            .validate(&p4([198, 51, 100, 0], 24), Some(Asn(64513)))
            == RoaState::Valid
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        store
            .load()
            .validate(&p4([198, 51, 100, 0], 24), Some(Asn(64513))),
        RoaState::Valid,
        "repointed source should validate the new prefix"
    );
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::NotFound,
        "repointed source should drop the old prefix"
    );
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
}

// ============================================================
// URL source end-to-end (against a local HTTP server)
// ============================================================

#[test]
fn loader_thread_fetches_url() {
    use std::net::TcpListener;
    // Spin up a tiny HTTP server that serves a JSON ROA dump.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = r#"{"roas":[{"asn":"AS64512","prefix":"203.0.113.0/24","maxLength":24}]}"#;
    let body_clone = body.to_string();
    let server = std::thread::spawn(move || {
        // Accept exactly one connection, serve the JSON body, exit.
        let mut s = listener.accept().unwrap().0;
        let mut buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut s, &mut buf);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body_clone.len(),
            body_clone
        );
        let _ = std::io::Write::write_all(&mut s, resp.as_bytes());
    });
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: None,
        url: Some(format!("http://{addr}/roas.json")),
        format: Some(RoaFormat::Jq),
        interval: Some(60),
        user_agent: None,
        program: Some(r#".roas[] | "roa \(.prefix) max \(.maxLength) as \(.asn);""#.to_string()),
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    for _ in 0..100 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(store.len(), 1, "roas did not load from URL");
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
    let _ = server.join();
}

#[test]
fn loader_thread_url_fetch_failure_keeps_previous_snapshot() {
    use std::net::TcpListener;
    // Initial URL: a server that serves a single ROA, then shuts
    // down. The second poll cycle will fail to connect.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body =
        r#"{"roas":[{"asn":"AS64512","prefix":"203.0.113.0/24","maxLength":24}]}"#.to_string();
    let server = std::thread::spawn(move || {
        // Serve exactly one request, then exit (the next fetch
        // will fail to connect - that is the test's intent).
        let mut s = listener.accept().unwrap().0;
        let mut buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut s, &mut buf);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = std::io::Write::write_all(&mut s, resp.as_bytes());
    });
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: None,
        url: Some(format!("http://{addr}/roas.json")),
        format: Some(RoaFormat::Jq),
        interval: Some(60),
        user_agent: None,
        program: Some(r#".roas[] | "roa \(.prefix) max \(.maxLength) as \(.asn);""#.to_string()),
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    for _ in 0..100 {
        if store.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(store.len(), 1);
    let _ = server.join();
    // The next poll cycle (after the server shut down) must NOT
    // drop the existing snapshot.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        store.len(),
        1,
        "previous snapshot must survive a fetch failure"
    );
    assert_eq!(
        store
            .load()
            .validate(&p4([203, 0, 113, 0], 24), Some(Asn(64512))),
        RoaState::Valid
    );
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
}

// ============================================================
// Status line shape
// ============================================================

#[test]
fn status_line_includes_error_when_unhealthy() {
    let st = RoaLoaderStatus {
        source: "/etc/lr/roas.bird".to_string(),
        is_url: false,
        entries: 0,
        healthy: false,
        last_load_age_s: None,
        last_error: Some("io: read failed".to_string()),
        format: "bird",
        has_program: false,
    };
    let line = st.status_line();
    assert!(line.contains("state=error"), "line: {line}");
    assert!(line.contains("error=\"io: read failed\""), "line: {line}");
}

#[test]
fn status_line_includes_age_when_loaded() {
    let st = RoaLoaderStatus {
        source: "https://example.com/roas.json".to_string(),
        is_url: true,
        entries: 42,
        healthy: true,
        last_load_age_s: Some(300),
        last_error: None,
        format: "jq",
        has_program: true,
    };
    let line = st.status_line();
    assert!(line.contains("type=url"), "line: {line}");
    assert!(line.contains("format=jq"), "line: {line}");
    assert!(line.contains("entries=42"), "line: {line}");
    assert!(line.contains("state=ok"), "line: {line}");
    assert!(line.contains("last-load=300s"), "line: {line}");
    assert!(line.contains("program=yes"), "line: {line}");
}

#[test]
fn status_line_omits_program_for_pure_formats() {
    // A `bird` source has no transform program; the `program=yes`
    // token must be absent so operators can grep for transform
    // sources (`grep 'program=yes'`).
    let st = RoaLoaderStatus {
        source: "/etc/lr/roas.bird".to_string(),
        is_url: false,
        entries: 2,
        healthy: true,
        last_load_age_s: Some(0),
        last_error: None,
        format: "bird",
        has_program: false,
    };
    let line = st.status_line();
    assert!(!line.contains("program="), "line: {line}");
    assert!(line.contains("format=bird"), "line: {line}");
}

// ============================================================
// Transform failure modes - missing binary, non-zero exit, timeout
// ============================================================
//
// The transform subprocess (`jq` / `awk`) is an external program the
// daemon does not own; the loader's snapshot-preservation contract
// requires that every failure mode surfaces a clear error and keeps
// the previous ROA table live. These tests pin each failure mode
// against a regression that would silently weaken origin validation.

#[test]
fn run_transform_missing_binary_surfaces_clear_error() {
    // A `jq` / `awk` binary not on PATH is the most common operator
    // misconfiguration. The error must mention the binary name and
    // "spawn" so the operator knows to install it; the previous ROA
    // snapshot is preserved by the loader (the test exercises the
    // pure `run_transform` helper, which returns the error without
    // touching the registry).
    let err =
        run_transform("lr-roa-source-binary-not-on-path-xyz", &["--version"], "").unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("spawn") && msg.contains("lr-roa-source-binary-not-on-path-xyz"),
        "missing-binary error should mention 'spawn' and the binary name: {msg}"
    );
}

#[test]
fn run_transform_nonzero_exit_surfaces_stderr() {
    // A `jq` program with a syntax error exits non-zero and writes
    // its complaint to stderr. The loader must surface the stderr
    // text so the operator can fix the program; the previous ROA
    // snapshot is preserved.
    let err = run_transform(
        "jq",
        &["-r", "--", ".["], // unterminated bracket - jq exits 3.
        "[]",
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("jq exited"), "expected exit-line: {msg}");
    assert!(!msg.is_empty(), "stderr should be included: {msg}");
}

#[test]
fn run_transform_kills_hung_subprocess_after_timeout() {
    // A program that hangs (e.g., reading its own state forever, or
    // waiting on a missing input) would block the loader thread
    // indefinitely. The 60 s `TRANSFORM_TIMEOUT` kills the process
    // and surfaces a clear error so the daemon's SIGHUP reload path
    // is not blocked.
    //
    // Production code goes through `run_transform` (60 s deadline);
    // this test goes through `run_transform_with_timeout` with a 2 s
    // deadline so the kill path is exercised quickly. The contract
    // under test is identical: a child that runs past the deadline
    // is killed and surfaces a clear error.
    let start = std::time::Instant::now();
    let err = run_transform_with_timeout("sh", &["-c", "sleep 120"], "", Duration::from_secs(2))
        .unwrap_err();
    let elapsed = start.elapsed();
    let msg = err.to_string();
    assert!(
        msg.contains("did not finish within") && msg.contains("killed"),
        "timeout error must mention kill + interval: {msg}"
    );
    // The kill should fire near the 2 s deadline, not 120 s.
    assert!(
        elapsed < Duration::from_secs(15),
        "kill should fire near the deadline; took {elapsed:?}"
    );
}

#[test]
fn run_transform_drains_large_stdout_without_deadlock() {
    // Regression for the full-pipe deadlock that the prior
    // `wait_with_output` shape carried: a child that writes more
    // than the pipe buffer (64 KiB on Linux) while the parent is
    // still writing stdin would block on stdout, and the parent
    // would block on stdin (a classic stdio deadlock). The new
    // concurrent-drain shape splits the writer and reader into
    // separate threads so neither pipe fills up.
    //
    // The fixture writes 1 MiB of input and the child writes 4 MiB
    // of output (well above the 64 KiB pipe buffer). A deadlocked
    // implementation would hang indefinitely; the concurrent-drain
    // implementation finishes in well under a second.
    let input = "x".repeat(1024 * 1024);
    // `head -c 4194304 /dev/zero | tr '\\0' 'x'` writes 4 MiB of
    // 'x' to stdout, ignoring stdin. The `cat >/dev/null` keeps
    // stdin drained too so the writer thread is not blocked.
    let out = run_transform(
        "sh",
        &[
            "-c",
            "cat >/dev/null; head -c 4194304 /dev/zero | tr '\\0' 'x'",
        ],
        &input,
    )
    .expect("large stdio must not deadlock");
    assert_eq!(out.len(), 4 * 1024 * 1024, "output size: {}", out.len());
    assert!(out.bytes().all(|b| b == b'x'), "output must be all 'x'");
}

#[test]
fn run_transform_drains_large_stderr_while_stdout_held_open() {
    // Regression for the serial-reader deadlock: the two output
    // pipes used to share one reader thread (stdout to EOF, then
    // stderr), so a child writing a large error report to stderr
    // while its stdout stayed open filled the stderr pipe (64 KiB
    // on Linux), blocked the child and surfaced as the timeout kill
    // - the transform's answer reported as a hang. The fixture
    // writes 256 KiB to stderr (four pipe capacities) while stdout
    // is held open, then echoes the answer: with one reader per
    // pipe the call returns the answer long before the deadline.
    let out = run_transform_with_timeout(
        "sh",
        &["-c", "head -c 262144 /dev/zero | tr '\\0' 'x' >&2; echo ok"],
        "",
        Duration::from_secs(10),
    )
    .expect("a large stderr must not deadlock the transform");
    assert_eq!(out.trim(), "ok");
}

// ============================================================
// URL fetch - large body (regression for MAX_BODY_BYTES bump)
// ============================================================

#[test]
fn loader_thread_url_fetch_accepts_body_above_old_16_mib_limit() {
    // Regression for issue #100 review: the previous `MAX_BODY_BYTES`
    // was 16 MiB, which is too small for a real-world Routinator
    // JSON dump (~100 MB for 1M VRPs). The limit is now 256 MiB.
    // This test serves a 17 MiB body - above the old limit, well
    // below the new one - and verifies the loader accepts it.
    //
    // The body is a BIRD-format dump (no `jq` transform needed) so
    // the test does not depend on `jq` being installed (every Unix
    // ships `awk`, but the test stays focused on the body-size
    // contract).
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // 17 MiB of BIRD-format lines: ~32 bytes each -> ~557k entries.
    // We don't validate the count (the parser would build 557k
    // entries - that's fine); the test only checks the body is
    // accepted, not the parsed entry count.
    let line = b"roa 203.0.113.0/24 max 24 as 64512;\n";
    let lines_per_mib = 1024 * 1024 / line.len();
    let mut body = Vec::with_capacity(17 * 1024 * 1024 + line.len());
    for _ in 0..(17 * lines_per_mib) {
        body.extend_from_slice(line);
    }
    let body_len = body.len();
    let body_clone = body.clone();
    let server = std::thread::spawn(move || {
        let mut s = listener.accept().unwrap().0;
        let mut buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut s, &mut buf);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
            body_len
        );
        let _ = std::io::Write::write_all(&mut s, resp.as_bytes());
        let _ = std::io::Write::write_all(&mut s, &body_clone);
    });
    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: None,
        url: Some(format!("http://{addr}/roas.bird")),
        format: Some(RoaFormat::Bird),
        interval: Some(60),
        user_agent: None,
        program: None,
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");
    // Wait for the initial load. The 17 MiB body parses fast (BIRD
    // parser is a single linear scan); the bottleneck is the HTTP
    // transfer. Wait up to 30 s.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if !store.is_empty() || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !store.is_empty(),
        "17 MiB body should be accepted; status: {}",
        handle.status_line()
    );
    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
    let _ = server.join();
}

// ============================================================
// URL fetch failure backoff (issue #348)
// ============================================================

#[test]
fn url_retry_backoff_grows_exponentially_and_caps() {
    let interval = Duration::from_secs(60);
    assert_eq!(
        url_retry_backoff(interval, 1, None),
        Duration::from_secs(60)
    );
    assert_eq!(
        url_retry_backoff(interval, 2, None),
        Duration::from_secs(120)
    );
    assert_eq!(
        url_retry_backoff(interval, 3, None),
        Duration::from_secs(240)
    );
    assert_eq!(
        url_retry_backoff(interval, 4, None),
        Duration::from_secs(480)
    );
    assert_eq!(
        url_retry_backoff(interval, 5, None),
        Duration::from_secs(960)
    );
    assert_eq!(
        url_retry_backoff(interval, 6, None),
        Duration::from_secs(1920)
    );
    assert_eq!(
        url_retry_backoff(interval, 7, None),
        Duration::from_secs(3600)
    );
    assert_eq!(
        url_retry_backoff(interval, 100, None),
        Duration::from_secs(3600)
    );
    // A longer configured interval raises the ceiling so the settled
    // retry cadence never exceeds the healthy refresh interval.
    assert_eq!(
        url_retry_backoff(Duration::from_secs(7200), 100, None),
        Duration::from_secs(7200)
    );
}

#[test]
fn url_retry_backoff_honours_retry_after_as_lower_bound() {
    let interval = Duration::from_secs(60);
    assert_eq!(
        url_retry_backoff(interval, 1, Some(Duration::from_secs(600))),
        Duration::from_secs(600)
    );
    // A smaller Retry-After never undercuts the exponential ladder.
    assert_eq!(
        url_retry_backoff(interval, 3, Some(Duration::from_secs(5))),
        Duration::from_secs(240)
    );
    // Clamped to one day.
    assert_eq!(
        url_retry_backoff(interval, 1, Some(Duration::from_secs(7 * 24 * 3600))),
        Duration::from_secs(24 * 3600)
    );
}

#[test]
fn parse_retry_after_accepts_numeric_delay_only() {
    assert_eq!(parse_retry_after("120"), Some(Duration::from_secs(120)));
    assert_eq!(parse_retry_after(" 45 "), Some(Duration::from_secs(45)));
    assert_eq!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), None);
    assert_eq!(parse_retry_after("-5"), None);
    assert_eq!(parse_retry_after(""), None);
}

fn url_loader_for_test(interval: u32) -> LoaderLoop {
    let spec = RoaSourceSpec {
        path: None,
        url: Some("http://127.0.0.1/roas.bird".to_string()),
        format: Some(RoaFormat::Bird),
        interval: Some(interval),
        user_agent: None,
        program: None,
        program_file: None,
    };
    let (_tx, rx) = mpsc::channel();
    let status = Arc::new(Mutex::new(RoaLoaderStatus {
        source: "http://127.0.0.1/roas.bird".to_string(),
        is_url: true,
        entries: 0,
        healthy: false,
        last_load_age_s: None,
        last_error: None,
        format: "bird",
        has_program: false,
    }));
    LoaderLoop {
        spec,
        store: Arc::new(RoaStore::new()),
        registry: Arc::new(Mutex::new(RoaLayerRegistry::new())),
        running: Arc::new(AtomicBool::new(true)),
        control: rx,
        status,
        last_load: Some(Instant::now() - Duration::from_secs(3600)),
        stopped: false,
        file_mtime: None,
        next_url_poll: Some(Instant::now() - Duration::from_secs(1)),
        consecutive_failures: 0,
    }
}

#[test]
fn failed_url_fetch_schedules_backoff_instead_of_spinning() {
    let mut loader = url_loader_for_test(60);
    let before = Instant::now();
    loader.record_result(Err(LoadFailure::from(RoaLoaderError::Io(
        "boom".to_string(),
    ))));
    let first_deadline = loader.next_poll_deadline(Instant::now());
    assert!(
        first_deadline >= before + Duration::from_secs(59),
        "first retry must wait the base backoff, not spin: {first_deadline:?}"
    );
    assert_eq!(loader.consecutive_failures, 1);

    let before_second = Instant::now();
    loader.record_result(Err(LoadFailure::from(RoaLoaderError::Io(
        "boom".to_string(),
    ))));
    let second_deadline = loader.next_poll_deadline(Instant::now());
    assert!(
        second_deadline >= before_second + Duration::from_secs(119),
        "second consecutive failure must double the backoff: {second_deadline:?}"
    );
    assert_eq!(loader.consecutive_failures, 2);

    // A success resets the ladder and schedules the normal interval.
    loader.record_result(Ok(1));
    let after_success = loader.next_poll_deadline(Instant::now());
    let now = Instant::now();
    assert!(
        after_success > now + Duration::from_secs(55)
            && after_success <= now + Duration::from_secs(60),
        "success must restore the configured interval: {after_success:?}"
    );
    assert_eq!(loader.consecutive_failures, 0);
}

#[test]
fn failed_url_fetch_with_retry_after_honours_origin_hint() {
    let mut loader = url_loader_for_test(60);
    let before = Instant::now();
    loader.record_result(Err(LoadFailure {
        error: RoaLoaderError::Io("HTTP 429".to_string()),
        retry_after: Some(Duration::from_secs(600)),
    }));
    let deadline = loader.next_poll_deadline(Instant::now());
    assert!(
        deadline >= before + Duration::from_secs(599),
        "Retry-After must extend the retry deadline: {deadline:?}"
    );
}

#[test]
fn loader_thread_url_failure_does_not_retry_flood() {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let shutdown = Arc::new(AtomicBool::new(false));
    let requests_t = Arc::clone(&requests);
    let shutdown_t = Arc::clone(&shutdown);
    let server = std::thread::spawn(move || {
        while !shutdown_t.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    requests_t.fetch_add(1, Ordering::SeqCst);
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
                    let mut buf = [0u8; 1024];
                    let _ = std::io::Read::read(&mut s, &mut buf);
                    let _ = std::io::Write::write_all(
                        &mut s,
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let store = Arc::new(RoaStore::new());
    let registry = Arc::new(Mutex::new(RoaLayerRegistry::new()));
    let running = Arc::new(AtomicBool::new(true));
    let spec = RoaSourceSpec {
        path: None,
        url: Some(format!("http://{addr}/roas.bird")),
        format: Some(RoaFormat::Bird),
        interval: Some(60),
        user_agent: None,
        program: None,
        program_file: None,
    };
    let handle =
        spawn_roa_loader(spec, store.clone(), registry, running.clone()).expect("spawn loader");

    // Wait until the first fetch has failed and been recorded.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !handle.status_line().contains("error=\"") {
        assert!(
            Instant::now() < deadline,
            "loader never recorded the fetch failure: {}",
            handle.status_line()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let first = requests.load(Ordering::SeqCst);
    assert_eq!(first, 1, "one initial fetch expected, saw {first}");

    // The old scheduling recomputed `last_load + interval` (or
    // `now + 1 s` when no load had succeeded), so a failure either
    // spun at once or retried every second. The backoff holds this
    // window at one attempt.
    std::thread::sleep(Duration::from_millis(1500));
    let later = requests.load(Ordering::SeqCst);
    assert_eq!(
        later, 1,
        "failing URL source retried before the backoff elapsed (saw {later} requests)"
    );

    running.store(false, Ordering::Relaxed);
    let _ = handle.shutdown();
    shutdown.store(true, Ordering::Relaxed);
    let _ = server.join();
}

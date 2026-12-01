use std::process::Command;

#[test]
fn failed_fetch_returns_an_error_without_printing_a_path() {
    let result = Command::new(env!("CARGO_BIN_EXE_lr"))
        .args(["bench", "fetch", "--to"])
        .arg(std::env::temp_dir())
        .env("LR_BENCH_MRT_URL", "invalid://fixture/bview.mrt.gz")
        .output()
        .expect("run lr bench fetch");

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("bench fetch: GET invalid://fixture/bview.mrt.gz:"),
        "{stderr}"
    );
}

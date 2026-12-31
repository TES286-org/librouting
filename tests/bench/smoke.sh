#!/usr/bin/env bash
# Check path parity and online soft reload with a local MRT fixture.
set -euo pipefail
cd "$(dirname "$0")/../.."

root=${LR_BENCH_OUT:-/tmp/lr_bench}
mkdir -p -- "$root"
smoke=$(mktemp -d "$root/smoke.XXXXXX")

# Exercise the real CLI fetch failure without depending on a network.
if LR_BENCH_MRT= LR_BENCH_MRT_URL=invalid://fixture/bview.mrt.gz \
        LR_BENCH_OUT="$smoke/fetch" bash tests/bench/real_data.sh >"$smoke/fetch.log" 2>&1; then
    echo "FAIL: the benchmark accepted a failed public MRT download"
    exit 1
fi
grep -Fq 'FAIL: could not fetch the public RIB dump' "$smoke/fetch.log"
grep -Fq 'bench fetch: GET invalid://fixture/bview.mrt.gz:' "$smoke/fetch.log"
echo "PASS: the benchmark detected a failed public MRT download"

python3 - "$smoke/fixture.mrt" <<'PY'
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack
import sys


def record(subtype, body):
    return pack("!IHHI", 0, 13, subtype, len(body)) + body


# RFC 6396 section 4.3.1-2. One four-octet-AS peer and two IPv4 RIB records.
peer_ip = IPv4Address("192.0.2.30").packed
peer_table = peer_ip + pack("!HHB", 0, 1, 2) + peer_ip * 2 + pack("!I", 64496)
attrs = (
    bytes.fromhex("40010100 40020602010000fbf0 400304") + peer_ip
    + bytes.fromhex("80040400000007 c00808 fc000007 ffff0000")
)
entry = pack("!HIH", 0, 0, len(attrs)) + attrs
dump = record(1, peer_table)
for sequence, prefix in enumerate(("198.51.100.0", "203.0.113.0")):
    body = pack("!IB", sequence, 24) + IPv4Address(prefix).packed[:3]
    dump += record(2, body + pack("!H", 1) + entry)
Path(sys.argv[1]).write_bytes(dump)
PY

export LR_BENCH_MRT="$smoke/fixture.mrt" LR_BENCH_CAP=0
LR_BENCH_OUT="$smoke/positive" bash tests/bench/real_data.sh

python3 - "$smoke/positive" <<'PY'
from pathlib import Path
import json
import os
import subprocess
import sys

report, = Path(sys.argv[1]).glob("run.*/comparison.txt")
targets = json.loads(report.read_text().splitlines()[-1])["targets"]
assert {row["label"]: row["routes_final"] for row in targets} == {"lr": 2, "bird": 2, "frr": 2}
assert all(row["rss_final_kb"] > 0 and row["convergence_s"] > 0 for row in targets)

run = report.parent
for target in targets:
    reload = target["soft_reload"]
    assert reload == json.loads((run / f"{target['label']}_reload.json").read_text())
    assert reload["routes_final"] == target["routes_final"]
    assert reload["source_refresh_requests"] == 1 and reload["source_updates_sent"] > 0
    assert reload["settled_s"] >= 5 and reload["rss_before_kb"] > 0
    assert 0 < reload["rss_final_kb"] <= reload["rss_peak_kb"]

assert (run / "frr_mrt_diff.log").read_text().count("IDENTICAL (2 prefixes)") == 2

snapshot = json.loads((run / "frr_target.json").read_text())
selected, = (
    path for path in snapshot["routes"]["203.0.113.0/24"]
    if path.get("bestpath", {}).get("overall")
)
selected["metric"] = (selected.get("metric") or 0) + 1
changed = run / "frr_changed.json"
changed.write_text(json.dumps(snapshot))
bin_dir = Path(os.environ.get("LR_BENCH_BIN_DIR") or "target/release")
if not (bin_dir / "lr").is_file():
    bin_dir = Path("target/debug")
result = subprocess.run(
    [str(bin_dir / "lr"), "mrt", "diff-frr", str(changed),
     str(run / "lr_target.mrt"), str(run / "bird_target.mrt")],
    capture_output=True, text=True,
)
assert result.returncode == 1, result
assert result.stdout.count("  203.0.113.0/24:") == 2, result
assert "IDENTICAL" not in result.stdout, result
print("PASS: both FRR comparisons detected the changed path")

truncated = run / "truncated.mrt"
truncated.write_bytes(Path(os.environ["LR_BENCH_MRT"]).read_bytes()[:-1])
result = subprocess.run(
    [str(bin_dir / "lr"), "bench", "replay", "--mrt", str(truncated),
     "--cap", "0", "--no-soft-reload", "--json"],
    capture_output=True, text=True,
)
assert result.returncode == 1 and "trailing truncation" in result.stderr, result
print("PASS: the benchmark rejected a partial final MRT record")
PY

# A working lr target alone cannot mask an enabled but dead FRR target.
if LR_BENCH_OUT="$smoke/negative" LR_BENCH_NO_BIRD=1 FRR_BGPD=false \
        bash tests/bench/real_data.sh >"$smoke/negative.log" 2>&1; then
    echo "FAIL: the benchmark accepted a failed FRR target"
    exit 1
fi
grep -Fq 'FAIL: frr did not produce a settled BGP route count and RSS' "$smoke/negative.log"
echo "PASS: the benchmark detected the failed FRR target"

# A reload acknowledgment without a BGP request must fail even with stable routes.
export REAL_BIRDC=${BIRDC:-birdc}
cat >"$smoke/noop-birdc" <<'SH'
#!/usr/bin/env bash
if [[ "$*" == *" reload in lrfeed" ]]; then
    printf '0015-lrfeed: reloading\n'
    exit 0
fi
exec "$REAL_BIRDC" "$@"
SH
chmod +x "$smoke/noop-birdc"
if LR_BENCH_OUT="$smoke/noop" LR_BENCH_DEADLINE=20 LR_BENCH_NO_FRR=1 BIRDC="$smoke/noop-birdc" \
        bash tests/bench/real_data.sh >"$smoke/noop.log" 2>&1; then
    echo "FAIL: the benchmark accepted an acknowledged reload without a BGP request"
    exit 1
fi
grep -Fq 'bird soft reload: routes did not settle after a live refresh; source requests 0' "$smoke/noop.log"
echo "PASS: the benchmark detected a reload acknowledgment without a BGP request"

# The multi-collector scenario with fixture-size feeds: the same
# mechanics the nightly multi-feed job runs at full scale - three
# sources in three ASes, one target importing every feed, the settle
# detection and the per-session bounds.
LR_MULTI_FEED_MRTS="$smoke/fixture.mrt $smoke/fixture.mrt $smoke/fixture.mrt" \
LR_MULTI_FEED_CAP=0 LR_MULTI_FEED_DEADLINE=60 LR_MULTI_FEED_READY=30 \
LR_MULTI_FEED_PORT=18310 LR_MULTI_FEED_OUT="$smoke/multi" \
    bash tests/bench/multi_feed.sh >"$smoke/multi.log" 2>&1 || {
    echo "FAIL: the multi-collector scenario failed on fixture feeds"
    cat "$smoke/multi.log"
    exit 1
}
python3 - "$smoke/multi" <<'PY'
import json
import sys
from pathlib import Path

run, = Path(sys.argv[1]).glob("run.*/report.json")
report = json.loads(run.read_text())
assert report["feeds"] == 3, report
assert report["failures"] == [], report
assert sorted(report["source_prefix_counts"].values()) == [2, 2, 2], report
assert report["target_adj_rib_in_total"] == 6, report
assert report["target_loc_rib_bgp_paths"] == 6, report
assert sorted(report["target_adj_rib_in_per_session"].values()) == [2, 2, 2], report
print("PASS: three fixture feeds landed whole in the one target")
PY

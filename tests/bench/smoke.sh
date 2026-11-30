#!/usr/bin/env bash
# Check sequential delivery to all three speakers without a public dump.
set -euo pipefail
cd "$(dirname "$0")/../.."

root=${LR_BENCH_OUT:-/tmp/lr_bench}
mkdir -p -- "$root"
smoke=$(mktemp -d "$root/smoke.XXXXXX")

python3 - "$smoke/fixture.mrt" <<'PY'
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack
import sys


def record(subtype, body):
    return pack("!IHHI", 0, 13, subtype, len(body)) + body


# RFC 6396 §4.3.1–2. One four-octet-AS peer and two IPv4 RIB records.
peer_ip = IPv4Address("192.0.2.30").packed
peer_table = peer_ip + pack("!HHB", 0, 1, 2) + peer_ip * 2 + pack("!I", 64496)
attrs = bytes.fromhex("40010100 40020602010000fbf0 400304") + peer_ip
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
import sys

report, = Path(sys.argv[1]).glob("run.*/comparison.txt")
targets = json.loads(report.read_text().splitlines()[-1])["targets"]
assert {row["label"]: row["routes_final"] for row in targets} == {"lr": 2, "bird": 2, "frr": 2}
assert all(row["rss_final_kb"] > 0 and row["convergence_s"] > 0 for row in targets)
PY

# A working lr target alone cannot mask an enabled but dead FRR target.
if LR_BENCH_OUT="$smoke/negative" LR_BENCH_NO_BIRD=1 FRR_BGPD=false \
        bash tests/bench/real_data.sh >"$smoke/negative.log" 2>&1; then
    echo "FAIL: the benchmark accepted a failed FRR target"
    exit 1
fi
grep -Fq 'FAIL: frr did not produce a settled BGP route count and RSS' "$smoke/negative.log"
echo "PASS: the benchmark detected the failed FRR target"

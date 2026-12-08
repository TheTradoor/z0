#!/bin/bash
# z0 zk-backend milestone 1: measure the salted-Merkle overhead on a small OpenVM program.
# Usage: bench/run.sh [n_hashes] [runs] [log_stacked_height]. Local only; nothing is pushed.
set -euo pipefail
source ~/.cargo/env
HERE=$(cd "$(dirname "$0")" && pwd)
N=${1:-2000}
RUNS=${2:-3}
LSH=${3:-20}
JOBS=${JOBS:-6}
[ -d "$HERE/.openvm-copy" ] || "$HERE/setup.sh"
export PATH="${OPENVM_BIN:-$HERE/../../bin/bin}:$PATH"
(cd "$HERE/guest" && nice -n 15 cargo openvm build >/dev/null)
EXE="$HERE/guest/openvm/release/zkb-bench-guest.vmexe"
for mode in off on; do
  feat=""
  if [ "$mode" = on ]; then feat="--features hiding"; fi
  (cd "$HERE/host" && CARGO_TARGET_DIR="$HERE/target-$mode" nice -n 15 cargo build -j "$JOBS" --release $feat 2>&1 | tail -2)
done
OUT="$HERE/results-$(date +%Y%m%d-%H%M%S).jsonl"
for r in $(seq 1 "$RUNS"); do
  for mode in off on; do
    /usr/bin/time -f '{"max_rss_kb": %M, "wall_s": %e}' -o /tmp/zkb-time.json \
      nice -n 5 "$HERE/target-$mode/release/zkb-bench-host" "$HERE/guest/openvm.toml" "$EXE" "$N" "$LSH" \
      > /tmp/zkb-run.json
    python3 "$HERE/merge.py" /tmp/zkb-run.json /tmp/zkb-time.json "$r" | tee -a "$OUT"
  done
done
echo "results: $OUT"

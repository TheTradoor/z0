#!/bin/bash
# z0 zk-backend milestone 2: proof size / time of the M1 benchmark guest under the default config
# and the PQ configurations (see pq-host/src/main.rs). Local only; nothing is pushed.
# Usage: bench/run-m2.sh [n_hashes] [runs] [log_stacked_height] [modes...]
# NATIVE=1 builds with `-C target-cpu=native` (AVX2 packed paths) into a separate target dir.
set -euo pipefail
source ~/.cargo/env
HERE=$(cd "$(dirname "$0")" && pwd)
N=${1:-30}
RUNS=${2:-3}
LSH=${3:-20}
shift $(( $# < 3 ? $# : 3 ))
MODES=${*:-default pq-inner pq-root rom}
JOBS=${JOBS:-6}
TDIR=target-pq
if [ "${NATIVE:-0}" = 1 ]; then
  export RUSTFLAGS="-C target-cpu=native"
  TDIR=target-pq-native
fi
[ -d "$HERE/.openvm-copy" ] || "$HERE/setup.sh"
export PATH="${OPENVM_BIN:-$HERE/../../bin/bin}:$PATH"
EXE="$HERE/guest/openvm/release/zkb-bench-guest.vmexe"
[ -f "$EXE" ] || (cd "$HERE/guest" && nice -n 15 cargo openvm build >/dev/null)
(cd "$HERE/pq-host" && CARGO_TARGET_DIR="$HERE/$TDIR" nice -n 15 cargo build --offline -j "$JOBS" --release 2>&1 | tail -1)
OUT="$HERE/results-m2-$TDIR-$(date +%Y%m%d-%H%M%S).jsonl"
for r in $(seq 1 "$RUNS"); do
  for mode in $MODES; do
    /usr/bin/time -f '{"max_rss_kb": %M, "wall_s": %e}' -o /tmp/zkb-m2-time.json \
      nice -n 5 "$HERE/$TDIR/release/zkb-pq-host" "$mode" "$EXE" "$N" "$LSH" \
      > /tmp/zkb-m2-run.json
    python3 "$HERE/merge.py" /tmp/zkb-m2-run.json /tmp/zkb-m2-time.json "$r" | tee -a "$OUT"
  done
done
echo "results: $OUT"

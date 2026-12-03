#!/usr/bin/env bash
# CPU measurements of the stake relations, one process per relation (peak RSS per run).
# Usage: bench/run_cpu.sh [repeats]   (fixtures: run the differential tests once)
set -euo pipefail
cd "$(dirname "$0")/.."
R=${1:-3}
BIN=${STAKE_BENCH:-${CARGO_TARGET_DIR:-target}/release/stake-bench}
KINDS=${STAKE_KINDS:-"attest:attest register:register exit:exit create:create1 create:create2"}
for k in $KINDS; do
  set -- ${k/:/ }
  nice "$BIN" "$1" "bench/fixtures/$2.bin" "$R" --shape
done

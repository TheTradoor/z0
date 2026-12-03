#!/usr/bin/env bash
# Run the Keccak / SHA3 AIR measurements, one process per configuration (peak RSS per run).
# Usage: bench/run.sh [log_stacked_height] [N...]
set -euo pipefail
cd "$(dirname "$0")/.."
LS=${1:-20}
shift || true
NS=${*:-"1 64 1024 4096"}
for n in $NS; do
  for mode in keccak sha3; do
    load=$(cut -d' ' -f1 /proc/loadavg)
    out=$(nice ./target/release/bench "$mode" "$n" "$LS")
    echo "${out%\}},\"load1\":$load}"
  done
done

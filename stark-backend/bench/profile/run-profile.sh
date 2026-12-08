#!/bin/bash
# Cycle profile of the z0 relation primitives (execution only, no proving). Local only.
# Uses the read-only pipeline prover binary in --plan mode (execute + segment) on the profile guest.
# Usage: bench/profile/run-profile.sh [reps...]
set -euo pipefail
source ~/.cargo/env
HERE=$(cd "$(dirname "$0")" && pwd)
export PATH="${OPENVM_BIN:-$HERE/../../../bin/bin}:$PATH"
PROVER=${Z0_PROVER:-$HERE/../../../pipeline/prover/target/release/z0-openvm-prover}
REPS=${*:-1 3}
[ -d "$HERE/../.openvm-copy" ] || "$HERE/../setup.sh"
(cd "$HERE/gen" && nice -n 15 cargo build -j 4 --release -q)
(cd "$HERE/guest" && nice -n 15 cargo openvm build 2>&1 | grep -v Transpiling | tail -2)
EXE="$HERE/guest/openvm/release/zkb-profile-guest.vmexe"
for r in $REPS; do
  "$HERE/gen/target/release/zkb-profile-gen" "$HERE/inputs" "$r"
  for m in 0 1 2 3; do
    out=$(nice -n 5 "$PROVER" "$HERE/guest/openvm.toml" "$EXE" "$HERE/inputs/mode$m-reps$r.json" 20 1073741824 --plan 2>/dev/null)
    insns=$(echo "$out" | grep '^seg [0-9]' | sed 's/.*: //; s/[^0-9]//g' | paste -sd+ | bc)
    segs=$(echo "$out" | head -1 | awk '{print $2}')
    echo "mode=$m reps=$r segments=$segs instructions=$insns"
  done
done

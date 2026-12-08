#!/bin/bash
# Prove and verify with the key packages a release ships, in one step.
#
#   scripts/mainnet-keys-e2e.sh <pa2-main package> <sa2-main package> <pa2-prover> <sa2-prover> [report file]
#
# 1. suite-params: every verifying key hashes to its manifest line, carries the app preset of
#    this build and meets the M-QROM 128 target of the estimator (exit 1 otherwise).
# 2. mainnet_keys_e2e: on a local chain with mainnet rules and these packages, a real proof of
#    each payment shape 1x2, 2x2, 8x2 and of each stake program is accepted in a block, the
#    wallet makes a bond with the given sa2-prover, and the wrong proofs are refused (among them
#    valid proofs for the test network's chain id). The test stops unless the packages are the
#    ones pinned in crates/z0-node/src/profile.rs.
#
# Optional: Z0_PA2_TEST_KEYS / Z0_SA2_TEST_KEYS (another package of each kind, for the
# wrong-key cases), Z0_KEYS_CACHE (proving keys, kept between runs), TMPDIR (chain data; use a
# disk, not tmpfs). About 14 GB of memory, one proof at a time, 1 to 2 hours on 20 threads.
# Heavy steps go through $HEAVY (default ../heavy next to the checkout when present).
set -euo pipefail
PA2=$(cd "${1:?pa2-main package}" && pwd)
SA2=$(cd "${2:?sa2-main package}" && pwd)
PROVER=$(realpath "${3:?pa2-prover}")
SA2_PROVER=$(realpath "${4:?sa2-prover}")
REPORT=${5:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HEAVY=${HEAVY:-$( [ -x "$ROOT/../heavy" ] && echo "$ROOT/../heavy" || true)}
J=${JOBS:-8}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}
cd "$ROOT"
$HEAVY cargo run --release --offline -j "$J" --manifest-path packaging/tools/suite-params/Cargo.toml -- "$PA2" "$SA2" | tee ${REPORT:+"$REPORT.params"}
[ -z "$REPORT" ] || : > "$REPORT"
export Z0_PA2_KEYS=$PA2 Z0_SA2_KEYS=$SA2 Z0_PA2_PROVER=$PROVER Z0_SA2_PROVER=$SA2_PROVER Z0_E2E_REPORT=$REPORT
$HEAVY nice -n 10 cargo test --release --offline -j "$J" -p z0-node --features pqzk --test mainnet_keys_e2e -- --ignored --nocapture

#!/bin/bash
# Re-pin PA2-MAIN (the pa2-d2-pqzk payment package of main and test) in one step.
#
#   scripts/repin-pa2.sh <payment-air checkout> <output dir> [shape ...]
#
# Builds payment-air's pqzk export_keys, exports the package with main's parameters
# (d2 --maturity 20160 --note 3; shapes default to 1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2), and writes
# its manifest SHA3-512 into rules::PA2_MAIN in crates/z0-node/src/profile.rs. Then run
# main_suites with Z0_SUITE_PACKAGES pointing at a directory where pa2-main-note3 is the new
# package, and copy the package to the release's payment-suites/pa2-main.
# Set HEAVY to a wrapper command (for example a memory-capped scope) for the heavy steps.
set -euo pipefail
PA=$(cd "${1:?payment-air checkout}" && pwd)
OUT=${2:?output dir}
shift 2
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HEAVY=${HEAVY:-}
SHAPES=("$@")
[ ${#SHAPES[@]} -gt 0 ] || SHAPES=(1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2)
TARGET=${CARGO_TARGET_DIR:-$PA/pqzk/target}
(cd "$PA" && CARGO_TARGET_DIR=$TARGET $HEAVY cargo build --release --manifest-path pqzk/Cargo.toml --example export_keys)
rm -rf "$OUT"
(cd "$PA" && $HEAVY "$TARGET/release/examples/export_keys" d2 "$OUT" --maturity 20160 --note 3 "${SHAPES[@]}")
M=$(python3 -c "import hashlib,sys;print(hashlib.sha3_512(open(sys.argv[1],'rb').read()).hexdigest())" "$OUT/manifest.txt")
P=$ROOT/crates/z0-node/src/profile.rs
python3 - "$P" "$M" <<'PY'
import re, sys
p, m = sys.argv[1], sys.argv[2]
s = open(p).read()
s2, n = re.subn(r'(name: "PA2-MAIN",\s*keys: "[^"]*",\s*manifest_sha3_512: ")[0-9a-f]{128}(")', lambda x: x.group(1) + m + x.group(2), s)
assert n == 1, "PA2_MAIN not found in profile.rs"
open(p, "w").write(s2)
PY
echo "PA2-MAIN manifest $M"
echo "package $OUT"

#!/bin/bash
# Re-pin SA2-MAIN (the sa2-pqzk stake package of main and test) in one step.
#
#   scripts/repin-sa2.sh <stake-air checkout> <output dir> [program=fixture ...]
#
# Builds stake-air's pqzk export_keys, exports the package with main's parameters
# (--params 2880,20160 --note 3 --d2), and writes its manifest SHA3-512 into
# rules::SA2_MAIN in crates/z0-node/src/profile.rs. The program list defaults to the
# current one (attest, exit, create1, create2 with the note-3 d2 fixtures); pass
# program=fixture pairs (paths relative to the stake-air checkout) when stake-air's
# program set changes. Then run main_suites with Z0_SUITE_PACKAGES pointing at a
# directory where sa2-main-note3 is the new package, and copy the package to the
# release's stake-suites/sa2-main.
# Set HEAVY to a wrapper command (for example a memory-capped scope) for the heavy steps.
set -euo pipefail
SA=$(cd "${1:?stake-air checkout}" && pwd)
OUT=${2:?output dir}
shift 2
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HEAVY=${HEAVY:-}
F=bench/fixtures
SPECS=("$@")
[ ${#SPECS[@]} -gt 0 ] || SPECS=(attest=$F/attest.bin exit=$F/note3/exit.bin create1=$F/note3/d2-create1.bin create2=$F/note3/d2-create2.bin)
TARGET=${CARGO_TARGET_DIR:-$SA/pqzk/target}
(cd "$SA" && CARGO_TARGET_DIR=$TARGET $HEAVY cargo build --release --manifest-path pqzk/Cargo.toml --example export_keys)
rm -rf "$OUT"
(cd "$SA" && $HEAVY "$TARGET/release/examples/export_keys" --params 2880,20160 --note 3 --d2 "$OUT" "${SPECS[@]}")
M=$(python3 -c "import hashlib,sys;print(hashlib.sha3_512(open(sys.argv[1],'rb').read()).hexdigest())" "$OUT/manifest.txt")
P=$ROOT/crates/z0-node/src/profile.rs
python3 - "$P" "$M" <<'EOF'
import re, sys
p, m = sys.argv[1], sys.argv[2]
s = open(p).read()
s2, n = re.subn(r'(name: "SA2-MAIN",\s*keys: "[^"]*",\s*manifest_sha3_512: ")[0-9a-f]{128}(")', lambda x: x.group(1) + m + x.group(2), s)
assert n == 1, "SA2_MAIN not found in profile.rs"
open(p, "w").write(s2)
EOF
echo "SA2-MAIN manifest $M"
echo "package $OUT"

#!/bin/bash
# Re-pin a PA2 payment package (pa2-d2-pqzk) of main or test in one step.
#
#   scripts/repin-pa2.sh [--profile main|test] <payment-air checkout> <output dir> [shape ...]
#
# Builds payment-air's pqzk export_keys, exports the package with the profile's parameters
# (d2 --maturity <reward maturity> --note 3: 20160 on main, 2880 on test; shapes default to
# 1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2), and writes its manifest SHA3-512 into rules::PA2_MAIN or
# rules::PA2_TEST in crates/z0-node/src/profile.rs. Then run main_suites with
# Z0_SUITE_PACKAGES pointing at a directory where pa2-<profile>-note3 is the new package, and
# copy the package to the release's payment-suites/pa2-<profile>.
# Heavy steps go through $HEAVY (default ../heavy next to the checkout when present).
set -euo pipefail
PROFILE=main
if [ "${1:-}" = --profile ]; then
    PROFILE=${2:?main or test}
    shift 2
fi
case $PROFILE in
    main) MATURITY=20160 ;;
    test) MATURITY=2880 ;;
    *) echo "unknown profile $PROFILE (main or test)" >&2; exit 2 ;;
esac
NAME=PA2-$(echo "$PROFILE" | tr a-z A-Z)
PA=$(cd "${1:?payment-air checkout}" && pwd)
OUT=${2:?output dir}
shift 2
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HEAVY=${HEAVY:-$( [ -x "$ROOT/../heavy" ] && echo "$ROOT/../heavy" || true)}
SHAPES=("$@")
[ ${#SHAPES[@]} -gt 0 ] || SHAPES=(1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2)
TARGET=${CARGO_TARGET_DIR:-$PA/pqzk/target}
(cd "$PA" && CARGO_TARGET_DIR=$TARGET $HEAVY cargo build --release --manifest-path pqzk/Cargo.toml --example export_keys)
rm -rf "$OUT"
(cd "$PA" && $HEAVY "$TARGET/release/examples/export_keys" d2 "$OUT" --maturity $MATURITY --note 3 "${SHAPES[@]}")
M=$(python3 -c "import hashlib,sys;print(hashlib.sha3_512(open(sys.argv[1],'rb').read()).hexdigest())" "$OUT/manifest.txt")
P=$ROOT/crates/z0-node/src/profile.rs
python3 - "$P" "$M" "$NAME" <<'PY'
import re, sys
p, m, name = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(p).read()
s2, n = re.subn(r'(name: "' + name + r'",\s*keys: "[^"]*",\s*manifest_sha3_512: ")[0-9a-f]{128}(")', lambda x: x.group(1) + m + x.group(2), s)
assert n == 1, name + " not found in profile.rs"
open(p, "w").write(s2)
PY
echo "$NAME manifest $M"
echo "package $OUT"

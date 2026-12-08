#!/bin/bash
# Re-pin an SA2 stake package (sa2-pqzk) of main or test in one step.
#
#   scripts/repin-sa2.sh [--profile main|test] <stake-air checkout> <output dir> [program=fixture ...]
#
# Builds stake-air's pqzk export_keys, exports the package with the profile's relation
# parameters (--params <epoch>,<reward maturity> --note 3 --d2: 2880,20160 on main, 2880,2880
# on test), and writes its manifest SHA3-512 into rules::SA2_MAIN or rules::SA2_TEST in
# crates/z0-node/src/profile.rs. The program list defaults to the current one (attest, exit,
# create1, create2, unbond with the note-3 d2 fixtures); pass program=fixture pairs (paths
# relative to the stake-air checkout) when stake-air's program set changes. Then run
# main_suites with Z0_SUITE_PACKAGES pointing at a directory where sa2-<profile>-note3 is the
# new package, and copy the package to the release's stake-suites/sa2-<profile>.
# Heavy steps go through $HEAVY (default ../heavy next to the checkout when present).
set -euo pipefail
PROFILE=main
if [ "${1:-}" = --profile ]; then
    PROFILE=${2:?main or test}
    shift 2
fi
case $PROFILE in
    main) PARAMS=2880,20160 ;;
    test) PARAMS=2880,2880 ;;
    *) echo "unknown profile $PROFILE (main or test)" >&2; exit 2 ;;
esac
NAME=SA2-$(echo "$PROFILE" | tr a-z A-Z)
SA=$(cd "${1:?stake-air checkout}" && pwd)
OUT=${2:?output dir}
shift 2
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HEAVY=${HEAVY:-$( [ -x "$ROOT/../heavy" ] && echo "$ROOT/../heavy" || true)}
F=bench/fixtures
SPECS=("$@")
[ ${#SPECS[@]} -gt 0 ] || SPECS=(attest=$F/note3/attest.bin exit=$F/note3/exit.bin create1=$F/note3/d2-create1.bin create2=$F/note3/d2-create2.bin unbond=$F/note3/unbond.bin)
TARGET=${CARGO_TARGET_DIR:-$SA/pqzk/target}
(cd "$SA" && CARGO_TARGET_DIR=$TARGET $HEAVY cargo build --release --manifest-path pqzk/Cargo.toml --example export_keys)
rm -rf "$OUT"
(cd "$SA" && $HEAVY "$TARGET/release/examples/export_keys" --params $PARAMS --note 3 --d2 "$OUT" "${SPECS[@]}")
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

#!/bin/bash
# z0 zk-backend, milestone 1 measurement setup (LOCAL ONLY, nothing is pushed anywhere).
#
# Makes a private copy of the pinned OpenVM v2.1.0 checkout (commit 05f3b73e) under
# bench/.openvm-copy (gitignored) and applies the single source change the fork needs:
# openvm-recursion destructures `WhirProof` exhaustively, which does not compile once the
# `hiding-merkle` feature adds the salt fields. The original checkout is only read.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=${OPENVM_SRC:-$HERE/../../openvm}
DST="$HERE/.openvm-copy"
test "$(git -C "$SRC" rev-parse HEAD)" = 05f3b73e7294fbb6d38155abafc98f1fe2bcfb73
rm -rf "$DST"
mkdir -p "$DST"
(cd "$SRC" && git ls-files -z | tar --null -cf - -T -) | (cd "$DST" && tar xf -)
perl -0pi -e 's/(            final_poly,\n)(        \} = &proof\.whir_proof;)/$1            ..\n$2/' \
  "$DST/crates/recursion/src/whir/mod.rs"
grep -q '^            \.\.$' "$DST/crates/recursion/src/whir/mod.rs"
echo "openvm copy ready at $DST"

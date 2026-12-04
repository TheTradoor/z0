#!/usr/bin/env bash
# Release archives for node operators and exchanges.
#
#   packaging/release/build.sh                                  # linux and windows
#   packaging/release/build.sh --targets linux --out /opt/z0/release/2026-12-03
#   packaging/release/build.sh --network /var/lib/z0d-bundle    # ship a network bundle too
#
# One archive per target, plus SHA256SUMS over the archives in the output directory:
#
#   z0-<version>-x86_64-linux-gnu.tar.gz     z0d z0-wallet z0-wallet-rpc z0-explorer pa2-prover
#   z0-<version>-x86_64-windows-gnu.zip      the same (.exe)
#
# Inside each archive: bin/, README.md (quickstart: node, exchange wallet RPC, mining),
# network/README.txt (the main profile: ports, the genesis bundle every node needs), examples/,
# systemd/ (Linux), LICENSE, THIRD_PARTY_NOTICES.md, BUILDINFO and SHA256SUMS over every file.
#
# Run it from a clean checkout (best a `git archive` export so uncommitted work never ships).
#
# Options:
#   --targets "<list>"   linux, windows (default: both)
#   --out <dir>          output directory (default <repo>/release-out)
#   --target-dir <dir>   cargo target directory shared by the workspaces
#                        (default <repo>/target-release)
#   --network <dir>      a network bundle to ship in network/: genesis.json, payment-suites/,
#                        stake-suites/ (from the genesis ceremony). Before the ceremony the
#                        suite keys alone may be shipped (no genesis.json). Without it network/
#                        only explains where the bundle comes from.
#   --no-prover          skip pa2-prover (exchanges need it for withdrawals)
#   --no-build           package binaries already in the target directory
#   --unlocked           build without --locked (only when a sibling moved past a lock file)
#
# Environment:
#   CARGO_BUILD_JOBS     parallel jobs (cargo reads it)
#   SOURCE_DATE_EPOCH    archive timestamps (default: now)
#   Z0_SOURCES           a file naming the source commit when the tree is not a git checkout
#                        (a line `project <commit>`); copied into BUILDINFO.
#
# Features: z0d is built with pqzk (the zero-knowledge suite verifiers main and test require),
# and pa2-prover in the same configuration. Never dev-stake-native or test-hooks.
# The Windows build is a cross build with mingw-w64 (x86_64-w64-mingw32-gcc and the
# x86_64-pc-windows-gnu rustup target).

set -euo pipefail

TARGETS="linux windows"
OUT=""
TARGET_DIR=""
NETWORK=""
PROVER=1
BUILD=1
LOCKED=--locked
while [ $# -gt 0 ]; do
    case "$1" in
        --targets) TARGETS="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --target-dir) TARGET_DIR="$2"; shift 2 ;;
        --network) NETWORK="$2"; shift 2 ;;
        --no-prover) PROVER=0; shift ;;
        --no-build) BUILD=0; shift ;;
        --unlocked) LOCKED=""; shift ;;
        -h|--help) sed -n "2,/^$/p" "$0"; exit 0 ;;
        *) echo "build.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$(cd "$HERE/../.." && pwd)"
ROOT="$PROJECT"
OUT="${OUT:-$ROOT/release-out}"
TARGET_DIR="${TARGET_DIR:-$ROOT/target-release}"
SOURCES="${Z0_SOURCES:-$ROOT/SOURCES}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(date +%s)}"
export TZ=UTC LC_ALL=C CARGO_INCREMENTAL=0
umask 022

need() { [ -e "$ROOT/$1" ] || { echo "build.sh: missing $ROOT/$1 (see the layout in the header)" >&2; exit 2; }; }
need crates/z0-node
need circuits/payment-air/pqzk/Cargo.toml
need circuits/stake-air/Cargo.toml
need stark-backend/Cargo.toml
if [ -n "$NETWORK" ]; then
    [ -s "$NETWORK/genesis.json" ] || [ -d "$NETWORK/payment-suites" ] || [ -d "$NETWORK/stake-suites" ] ||
        { echo "build.sh: $NETWORK has no genesis.json and no suite keys" >&2; exit 2; }
fi

# Version: the workspace version plus the project commit when known.
VERSION="$(awk '/^\[workspace.package\]/{s=1;next} /^\[/{s=0} s && /^version/{gsub(/[" ]/,"",$0); sub(/version=/,"",$0); print; exit}' "$PROJECT/Cargo.toml")"
COMMIT=""
if git -C "$PROJECT" rev-parse --git-dir >/dev/null 2>&1; then
    COMMIT="$(git -C "$PROJECT" rev-parse HEAD)"
elif [ -f "$SOURCES" ]; then
    COMMIT="$(awk '$1=="project"{print $2; exit}' "$SOURCES")"
fi
[ -n "$COMMIT" ] && VERSION="$VERSION-g${COMMIT:0:7}"

triple_of() {
    case "$1" in
        linux) echo x86_64-unknown-linux-gnu ;;
        windows) echo x86_64-pc-windows-gnu ;;
        *) echo "build.sh: unknown target $1 (linux, windows)" >&2; exit 2 ;;
    esac
}
label_of() {
    case "$1" in
        linux) echo x86_64-linux-gnu ;;
        windows) echo x86_64-windows-gnu ;;
    esac
}
project_bins() { echo "z0d z0-wallet z0-wallet-rpc z0-explorer"; }
for t in $TARGETS; do triple_of "$t" >/dev/null; done

mkdir -p "$OUT"
LOG="$OUT/build.log"
echo "== z0 release $VERSION, targets: $TARGETS, out: $OUT" | tee -a "$LOG"

# Path remapping keeps build-host paths out of the binaries.
CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$ROOT=/z0"

cargo_build() { # <manifest dir> <triple> <cargo args...>
    local dir="$1" triple="$2"; shift 2
    echo "== $(date -u +%FT%TZ) cargo build ($dir, $triple): $*" | tee -a "$LOG"
    local rc=0 mark
    mark="$(wc -l < "$LOG")"
    (cd "$ROOT/$dir" && cargo build --release $LOCKED --target "$triple" --target-dir "$TARGET_DIR" "$@") >> "$LOG" 2>&1 || rc=$?
    tail -n +"$((mark + 1))" "$LOG" | grep -E "^error|Finished" | head -20 || true
    if [ "$rc" != 0 ]; then
        echo "build.sh: cargo build failed in $dir for $triple (exit $rc, see $LOG)" >&2
        exit 1
    fi
}

if [ "$BUILD" = 1 ]; then
    for t in $TARGETS; do
        triple="$(triple_of "$t")"
        bargs=(); for b in $(project_bins); do bargs+=(--bin "$b"); done
        cargo_build . "$triple" -p z0-node -p z0-wallet -p z0-explorer \
            --features z0-node/pqzk "${bargs[@]}"
        if [ "$PROVER" = 1 ]; then
            cargo_build circuits/payment-air/pqzk "$triple" -p payment-air --bin pa2-prover
        fi
    done
fi

sha_list() { (cd "$1" && find . -type f ! -name SHA256SUMS -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$1/SHA256SUMS"; }

for t in $TARGETS; do
    triple="$(triple_of "$t")"
    name="z0-$VERSION-$(label_of "$t")"
    d="$OUT/$name"
    exe=""; [ "$t" = windows ] && exe=.exe
    rm -rf "$d"; mkdir -p "$d/bin" "$d/network" "$d/examples"
    bins="$(project_bins)"
    [ "$PROVER" = 1 ] && bins="$bins pa2-prover"
    for b in $bins; do
        install -m 0755 "$TARGET_DIR/$triple/release/$b$exe" "$d/bin/$b$exe"
    done
    sed -e "s/@VERSION@/$VERSION/g" -e "s/@TARGET@/$(label_of "$t")/g" "$HERE/QUICKSTART.md" > "$d/README.md"
    install -m 0644 "$HERE/network-main.txt" "$d/network/README.txt"
    if [ -n "$NETWORK" ]; then
        for s in payment-suites stake-suites; do
            [ -d "$NETWORK/$s" ] && cp -rL "$NETWORK/$s" "$d/network/"
        done
        if [ -s "$NETWORK/genesis.json" ]; then
            cp -a "$NETWORK/genesis.json" "$d/network/"
            (cd "$d/network" && sha256sum genesis.json > genesis.json.sha256)
        fi
    fi
    install -m 0644 "$PROJECT/packaging/systemd/env/main.env" "$d/examples/main.env"
    if [ "$t" = linux ]; then
        mkdir -p "$d/systemd"
        cp -a "$PROJECT/packaging/systemd/." "$d/systemd/"
    fi
    install -m 0644 "$PROJECT/LICENSE" "$PROJECT/THIRD_PARTY_NOTICES.md" "$d/"
    {
        echo "version $VERSION"
        echo "target $triple"
        echo "built $(date -u -d "@$SOURCE_DATE_EPOCH" +%FT%TZ)"
        [ -n "$COMMIT" ] && echo "project $COMMIT"
        [ -f "$SOURCES" ] && grep -v '^project ' "$SOURCES" || true
        echo "z0d features pqzk"
        for m in "$d"/network/*-suites/*/manifest.txt; do
            [ -f "$m" ] && echo "manifest ${m#$d/} sha3-512 $(openssl dgst -sha3-512 -r "$m" | cut -d" " -f1)"
        done
        rustc -vV
        cargo -V
    } > "$d/BUILDINFO"
    find "$d" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    sha_list "$d"
    touch -d "@$SOURCE_DATE_EPOCH" "$d/SHA256SUMS"
    if [ "$t" = windows ]; then
        rm -f "$d.zip"
        python3 - "$OUT" "$name" "$SOURCE_DATE_EPOCH" <<'PY'
import os, sys, time, zipfile
out, name, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
stamp = time.gmtime(max(epoch, 315532800))[:6]
with zipfile.ZipFile(os.path.join(out, name + ".zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for top, dirs, files in os.walk(os.path.join(out, name)):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(top, f)
            info = zipfile.ZipInfo(os.path.relpath(p, out), stamp)
            info.external_attr = (os.stat(p).st_mode & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as fh:
                z.writestr(info, fh.read())
PY
        echo "$d.zip" | tee -a "$LOG"
    else
        tar -C "$OUT" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
            -cf - "$name" | gzip -9n > "$d.tar.gz"
        echo "$d.tar.gz" | tee -a "$LOG"
    fi
done

(cd "$OUT" && find . -maxdepth 1 -type f \( -name 'z0-*.tar.gz' -o -name 'z0-*.zip' \) -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$OUT/SHA256SUMS"
echo "== archives ($OUT/SHA256SUMS)" | tee -a "$LOG"
cat "$OUT/SHA256SUMS" | tee -a "$LOG"

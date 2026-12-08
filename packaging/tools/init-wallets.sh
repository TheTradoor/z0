#!/usr/bin/env bash
# Create the genesis wallets of a network and print the `z0d genesis` line that uses them
# (docs/deployment.md, "Mainnet (private) initialisation", step 2).
#
#   packaging/tools/init-wallets.sh [network]      (default z0-main; also z0-test, z0-dev...)
#
# Environment: DIR (default $HOME/z0-main-wallets), Z0_WALLET (the z0-wallet binary,
# default `z0-wallet` on PATH).
#
# Wallets: launch-reserve (the premine), founder-1, founder-2, development (the 10% fund), and
# one pool payout wallet per family (pool-sha256d, pool-scrypt, pool-qpow). A capability is
# bound to its chain id, so another network name needs another directory and new wallets.
# For the public launch these wallets are created offline; only the hex capabilities go
# into `z0d genesis`.
#
# Per wallet, in DIR (mode 0700, every file 0600; NEVER commit these):
#   <name>.json        the encrypted wallet
#   <name>.passphrase  its random passphrase
#   <name>.phrase      the output of `create`, including the 24-word recovery phrase
#   <name>.capability  hex capability (what `z0d genesis` and the pools take)
#   <name>.address     z0 address (z01... on z0-main)
# Existing wallets are kept; only the capability and address files are refreshed.
set -euo pipefail

NET="${1:-z0-main}"
DIR="${DIR:-$HOME/z0-main-wallets}"
WALLET="${Z0_WALLET:-z0-wallet}"
case "$NET" in
    z0-main) PROFILE=main; NAME="" ;;
    z0-test) PROFILE=test; NAME="" ;;
    z0-dev*) PROFILE=dev; NAME=" --name $NET" ;;
    *) echo "not a z0 network name (z0-main, z0-test, z0-dev...): $NET" >&2; exit 1 ;;
esac

umask 077
mkdir -p "$DIR"
chmod 700 "$DIR"
for name in launch-reserve founder-1 founder-2 development pool-sha256d pool-scrypt pool-qpow; do
    w="$DIR/$name"
    run() { "$WALLET" --wallet "$w.json" --passphrase-file "$w.passphrase" "$@"; }
    if [ -e "$w.json" ]; then
        echo "keeping $w.json" >&2
    else
        head -c 32 /dev/urandom | base64 | tr -d '\n' > "$w.passphrase"
        echo >> "$w.passphrase"
        run create --network "$NET" > "$w.phrase"
        echo "created $w.json (recovery phrase in $w.phrase)" >&2
    fi
    run address --hex > "$w.capability"
    run address > "$w.address"
done

cap() { tr -d '[:space:]' < "$DIR/$1.capability"; }
cat <<EOF
# Genesis (run once, then copy the file it writes to every node of the network):
z0d genesis --network $PROFILE$NAME --data-dir /var/lib/z0d \\
  --premine $(cap launch-reserve) \\
  --founder1 $(cap founder-1) \\
  --founder2 $(cap founder-2) \\
  --development $(cap development) \\
  --pa2-keys payment-suites/pa2-main --sa2-keys stake-suites/sa2-main \\
  --anchoring /etc/z0/anchoring.json
# Pool payouts (z0 side): $DIR/pool-{sha256d,scrypt,qpow}.capability
EOF

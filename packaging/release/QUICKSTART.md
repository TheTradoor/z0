# z0 @VERSION@ (@TARGET@)

Binaries for node operators and exchanges. Check the archive first:
`sha256sum -c SHA256SUMS` (Windows: `Get-FileHash -Algorithm SHA256 <file>` against the list).
Compare the archive itself with the `SHA256SUMS` published next to it.

| Binary | Role |
|---|---|
| `z0d` | full node: validates every block, local JSON RPC, P2P |
| `z0-wallet` | wallet command line (create, addresses, send, view keys, payment proofs) |
| `z0-wallet-rpc` | wallet server for exchanges and payment processors (JSON RPC) |
| `pa2-prover` | payment prover that `z0-wallet-rpc` starts for withdrawals |
| `z0-explorer` | optional read-only block explorer over your own node |

Ports on main: node RPC 9930 (localhost), P2P 9931 (open this one), wallet RPC 9940
(localhost), explorer 9950 (localhost).

## 1. Run a node

The node needs the network bundle in its data directory: `genesis.json`, `payment-suites/` and
`stake-suites/` (see `network/README.txt`).

```
mkdir -p /var/lib/z0d
cp -a network/genesis.json network/payment-suites network/stake-suites /var/lib/z0d/
bin/z0d --network main /var/lib/z0d 127.0.0.1:9930 0.0.0.0:9931 <seed host:9931#fingerprint> ...
```

At start z0d prints `network z0-main (main)` and the genesis id. It must equal the published id.
It writes `/var/lib/z0d/rpc-token` (the RPC bearer token) and `p2p-identity` (keep it: peers
pin its fingerprint). Status:

```
curl -s -H "Authorization: Bearer $(cat /var/lib/z0d/rpc-token)" \
  -d '{"method":"getinfo","params":{}}' http://127.0.0.1:9930
```

Linux service: install `bin/*` to `/usr/local/bin`, `systemd/z0d@.service` to
`/etc/systemd/system`, `systemd/sysusers.d/z0.conf` to `/usr/lib/sysusers.d` and
`examples/main.env` as `/etc/z0/main.env`, then `systemctl enable --now z0d@main`. The unit's
data directory is `/var/lib/z0d/main`: put the network bundle there first.

Windows: run from PowerShell with a data directory such as `$env:LOCALAPPDATA\z0\main`. This
build reads the token seed from `/dev/urandom`, which Windows lacks, so create the token before
the first start:
`-join ((1..24) | % { '{0:x2}' -f (Get-Random -Max 256) }) | Set-Content -NoNewline rpc-token`
in the data directory.

## 2. Exchange wallet server

```
bin/z0-wallet --wallet hot.json create --network z0-main       # prints 24 words once: store offline
bin/z0-wallet-rpc --wallet hot.json --passphrase-file hot.pass \
  --node http://127.0.0.1:9930 --node-token-file /var/lib/z0d/rpc-token \
  --prover-kind pa2 --pa2-prover bin/pa2-prover --pa2-keys /var/lib/z0d/payment-suites/pa2-main
```

The server listens on 127.0.0.1:9940 and writes its own bearer token (`--token-file`). Calls:

```
T=$(cat rpc-token)
curl -s -H "Authorization: Bearer $T" -d '{"method":"new_address","params":{"label":"customer-1"}}' http://127.0.0.1:9940
curl -s -H "Authorization: Bearer $T" -d '{"method":"get_transfers","params":{"out":false}}' http://127.0.0.1:9940
curl -s -H "Authorization: Bearer $T" -d '{"method":"transfer","params":{"address":"z01...","amount":100000000,"fee":10000}}' http://127.0.0.1:9940
```

1. One subaddress per customer (`new_address`). Credit each incoming transfer once, keyed by its
   `commitment`, when `final` is true.
2. Withdrawals: `transfer` returns a job; poll `get_transfer_status`. A CPU proof takes about
   1 to 3 minutes and 5 to 12 GB of memory.
3. Cold storage: keep the spending wallet offline and run a watch-only file
   (`z0-wallet export-view-key`, `create-watch`).
4. Supply: `getsupply` on the node.

## 3. Mining

Three proof families share the chain: SHA256d and Scrypt (merged mined with DigiByte and
Dogecoin through a pool) and QPoW (merged with Quantus, GPU or CPU).

1. SHA256d and Scrypt: point the hardware at a z0 pool's Stratum port.
2. QPoW: `z0-miner --address <your z01 address>` from https://github.com/z0-Network/z0-Miner
   (CUDA and non-CUDA builds for Windows and Linux).

Mined rewards mature after 20,160 blocks (one week).

# Running a node

This page covers building z0, starting a node, its RPC, the systemd units, the wallet command
line and the wallet server that exchanges run. Sources: `crates/z0-node/src/{main,rpc,profile}.rs`,
`crates/z0-wallet/src/bin`, `packaging/systemd`, `packaging/release`.

## Build

Rust 1.94.1 or newer, a C compiler and git, on Linux or Windows.

```
cargo build --release --locked -p z0-node -p z0-wallet -p z0-explorer --features z0-node/pqzk
```

This gives `z0d`, `z0-wallet`, `z0-wallet-rpc` and `z0-explorer` in `target/release`. Wallets
that send payments also need the payment prover, and stakers need the stake prover:

```
cargo build --release --locked --manifest-path circuits/payment-air/pqzk/Cargo.toml -p payment-air --bin pa2-prover
cargo build --release --locked --manifest-path circuits/stake-air/pqzk/Cargo.toml --bin sa2-prover
```

Release archives are built by `packaging/release/build.sh`, reproducible builds by
`packaging/repro/build.sh`.

## Networks and ports

| Network | Name | Node RPC | P2P | Wallet RPC | Explorer |
|---|---|---|---|---|---|
| main | `z0-main` | 9930 | 9931 | 9940 | 9950 |
| test | `z0-test...` | 19930 | 19931 | 19940 | 19950 |
| dev | any other | 29930 | 29931 | 29940 | 29950 |

Only the P2P port should be reachable from outside. The node RPC, wallet RPC and explorer listen
on localhost.

## The network bundle

A main or test node starts only from the network bundle, which it never creates itself:

| File | Content |
|---|---|
| `genesis.json` | the genesis parameters |
| `payment-suites/` | the payment suite key package pinned by `genesis.json` |
| `stake-suites/` | the stake suite key package pinned by `genesis.json` |

Copy all three into the data directory before the first start. Then check them against the
launch announcement:

* `sha256sum genesis.json` must equal the published SHA-256.
* The genesis id that z0d prints at start must equal the published genesis id.

z0d checks `genesis.json` against the built in profile at every start, and each suite directory
against its pinned manifest hash ([proofs.md](proofs.md)). It refuses to start on any mismatch.

## Start

```
z0d --network main /var/lib/z0d 127.0.0.1:9930 0.0.0.0:9931 <seed host:9931#fingerprint> ...
```

The arguments are the data directory, the RPC address, the P2P address and any number of
peers. The default network is main. At start z0d prints `network z0-main (main)` and the genesis
id, then writes two files to the data directory:

| File | Purpose |
|---|---|
| `rpc-token` | the bearer token of the local RPC |
| `p2p-identity` | the node's ML-DSA-87 identity. Keep it: peers pin its fingerprint |

A peer is `host:port`, or `host:port#<64 hex>` to pin its identity fingerprint. The fingerprint
is printed at start. A connection to a pinned peer that presents another identity is refused. Pinning applies to outbound peers only.

Options:

| Flag | Effect |
|---|---|
| `--network main\|test\|dev` | the network profile |
| `--proxy host:port` | every outbound connection through SOCKS5, for example Tor |
| `--max-inbound N` | inbound peer limit, default 64, with at most 4 per address and 8 per subnet |
| `--min-relay-fee N` | minimum fee in atoms per MiB of statement and proof, default 0 |
| `--public-rpc addr` | a second, read only RPC for light wallets (below) |
| `--public-rpc-trust-proxy` | take the client address from a reverse proxy header |

A local development chain needs no bundle: `z0d --network dev z0-dev-data`.

On Windows, run z0d from PowerShell with a data directory such as `$env:LOCALAPPDATA\z0\main`.

## RPC

The node RPC is JSON over HTTP POST with the token as bearer:

```
curl -s -H "Authorization: Bearer $(cat /var/lib/z0d/rpc-token)" \
  -d '{"method":"getinfo","params":{}}' http://127.0.0.1:9930
```

| Method | Returns |
|---|---|
| `getinfo` | network, version, height, tip, active families and peers |
| `getblockcount` | the height |
| `getblocks` | blocks from a height, for wallets that scan |
| `getspendwitness` | the Merkle and origin paths a payment proof needs |
| `submitpayment` | accepts a payment into the mempool and relays it |
| `gettxstatus` | for a commitment, nullifier or id: `in_mempool`, `found`, `final` |
| `getsupply` | issued by role, burned, open staking budgets ([issuance.md](issuance.md)) |
| `getfinality` | justified checkpoint, checkpoint and depth final heights ([consensus.md](consensus.md)) |
| `getstakinginfo` | epoch, eligible weight and budgets ([staking.md](staking.md)) |
| `resolveaddress` | the capability behind a short address ([addresses.md](addresses.md)) |
| `getpeerinfo` | connected peers |

### Public RPC

`z0d --public-rpc 0.0.0.0:PORT` opens a second endpoint without a token for light wallets. It
serves only what a light wallet needs (chain info, blocks, witness paths, address resolution
and `submitpayment`), with connection and rate limits per client. Put a TLS reverse proxy in
front of it and pass `--public-rpc-trust-proxy` so the limits apply per real client. Light
wallets connect with `z0-wallet --public-node https://...` ([privacy.md](privacy.md)).

## systemd

`packaging/systemd` holds one unit per service, each run once per network (`z0d@main`,
`z0d@test`):

| Unit | Runs as | State |
|---|---|---|
| `z0d@.service` | `z0` | `/var/lib/z0d/<network>` |
| `z0-wallet-rpc@.service` | `z0-wallet` | `/var/lib/z0-wallet-rpc/<network>` |
| `z0-explorer@.service` | a dynamic user | none |

Install:

1. Copy the binaries to `/usr/local/bin`.
2. Copy `sysusers.d/z0.conf` to `/usr/lib/sysusers.d/` and run `systemd-sysusers`.
3. Copy the units to `/etc/systemd/system/`.
4. Copy `env/<network>.env` to `/etc/z0/<network>.env` and set the peers in `Z0D_PEERS`.
5. Put the network bundle into `/var/lib/z0d/<network>`.
6. `systemctl daemon-reload && systemctl enable --now z0d@main`

The env file sets `Z0D_RPC`, `Z0D_P2P`, `Z0D_PEERS`, `Z0D_ARGS` and the wallet server and
explorer addresses. It is shared by the three units of a network. The node unit does not pass
`--network`, so the test file needs `Z0D_ARGS=--network test`. Extra flags such as
`--proxy 127.0.0.1:9050` go in `Z0D_ARGS` too.

The wallet server and explorer read the node token as a systemd credential, so they never need
access to the node's directory. The wallet server reads its passphrase from
`/etc/z0/wallet-rpc-<network>.passphrase` (root only, first line).

## Wallet command line

```
z0-wallet --wallet my.json create --network z0-main
z0-wallet --wallet my.json address
z0-wallet --wallet my.json sync --token-file /var/lib/z0d/rpc-token
z0-wallet --wallet my.json balance
z0-wallet --wallet my.json send --to <address> --amount 1.5 \
  --token-file /var/lib/z0d/rpc-token --pa2-prover pa2-prover \
  --pa2-keys /var/lib/z0d/payment-suites/pa2-main
```

`create` prints the 24 recovery words once. `restore` rebuilds a wallet from them. The
passphrase comes from the prompt, the `Z0_WALLET_PASSPHRASE` variable or `--passphrase-file`.
Every command that talks to a node takes `--node` (default `http://127.0.0.1:9930`) and
`--token-file`, or `--public-node` in light mode.

| Command | Does |
|---|---|
| `address` | the short address, `--hex` for the capability, `--request` for a `z0:` link |
| `new-address`, `addresses` | subaddresses |
| `sync`, `receive` | scan the chain for incoming notes |
| `send` | a payment. `--fee zero\|low\|normal\|high`, `--max-inputs`, `--register` |
| `consolidate` | merge small notes |
| `transfers` | history |
| `prove-payment`, `verify-payment` | payment proofs for one note |
| `export-view-key`, `create-watch` | watch only wallets |
| `stake`, `bonds`, `unstake`, `withdraw`, `recover-bonds` | bonds ([staking.md](staking.md)) |
| `staking-daemon` | attests and votes, with `--sa2-prover` and `--sa2-keys` |
| `backup`, `show-phrase` | backups |

## Exchanges

Exchanges and payment processors run `z0-wallet-rpc`, a JSON RPC wallet server beside the node:

```
z0-wallet --wallet hot.json create --network z0-main
z0-wallet-rpc --wallet hot.json --passphrase-file hot.pass \
  --node http://127.0.0.1:9930 --node-token-file /var/lib/z0d/rpc-token \
  --prover-kind pa2 --pa2-prover pa2-prover --pa2-keys /var/lib/z0d/payment-suites/pa2-main
```

It listens on 127.0.0.1:9940 and writes its own bearer token to `--token-file`.

```
T=$(cat z0-wallet-rpc-token)
curl -s -H "Authorization: Bearer $T" -d '{"method":"new_address","params":{"label":"customer-1"}}' http://127.0.0.1:9940
curl -s -H "Authorization: Bearer $T" -d '{"method":"get_transfers","params":{"out":false}}' http://127.0.0.1:9940
```

| Method | Use |
|---|---|
| `get_height`, `refresh` | sync state, rescan now |
| `get_balance` | balances, total and spendable |
| `get_address`, `new_address`, `list_addresses` | addresses and subaddresses |
| `register_address`, `get_registration` | the registry entry of the wallet |
| `get_transfers` | incoming and outgoing transfers |
| `transfer`, `get_transfer_status` | withdrawals |
| `consolidate` | merge small notes |
| `prove_payment`, `verify_payment` | payment proofs |
| `validate_address` | checks an address for this network |

**Deposit addresses.** Give each customer a subaddress (`new_address`). Subaddresses are tagged
short addresses ([addresses.md](addresses.md)). They can be paid once the wallet's capability
is registered: call `register_address` once, which burns 0.01 Z0, and check it with
`get_registration`.

**Crediting.** Every incoming transfer has a `commitment`, a `confirmations` count
(`tip - height + 1`) and a `final` flag. Credit each transfer once, keyed by its commitment,
when `final` is true. A block is final when its height is at most `tip - 60` or at most the
latest finalized checkpoint, whichever comes first ([consensus.md](consensus.md)). The node's
`gettxstatus` gives the same answer for a commitment.

**Withdrawals.** `transfer` takes an address, an amount in atoms and a fee, and returns a job,
since the proof takes time. Poll `get_transfer_status` until the job is done. A CPU proof takes
about 1 to 3 minutes and 5 to 12 GB of memory. Use the standard fee steps (0, 1,000, 10,000 or
100,000 atoms): another value makes the exchange's payments stand out.

**Cold storage.** Keep the spending wallet offline. `z0-wallet export-view-key` and
`create-watch` make a watch only wallet that sees every deposit and cannot spend.

**Supply.** `getsupply` on the node.

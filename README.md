# z0

z0 is a private, post quantum payment chain. Payments and stakes are proven with zero knowledge
STARK proofs, keys are ML-DSA and ML-KEM, and blocks are merged mined with SHA256d, Scrypt and
QPoW parent chains.

This repository holds the node `z0d`, the wallet core with its command line and RPC server, the
block explorer, the payment and stake circuits, and the stark-backend fork they build on.

## Layout

| Path | Contents |
|---|---|
| `crates/` | node, chain, ledger, mining, wallet, explorer |
| `circuits/payment-air`, `circuits/stake-air` | payment and stake proof circuits, provers |
| `stark-backend/` | the OpenVM STARK backend fork with zero knowledge and PQ parameters |
| `vendor/` | small upstream crates the build needs |
| `packaging/` | release, reproducible build and systemd files |

## Requirements

Rust 1.94.1 or newer, a C compiler and git, on Linux or Windows.

## Build

```
git clone https://github.com/z0-Network/z0
cd z0
cargo build --release --locked -p z0-node -p z0-wallet -p z0-explorer --features z0-node/pqzk
```

Binaries land in `target/release`: `z0d`, `z0-wallet`, `z0-wallet-rpc`, `z0-explorer`.

The payment prover the wallet uses for sends:

```
cargo build --release --locked --manifest-path circuits/payment-air/pqzk/Cargo.toml -p payment-air --bin pa2-prover
```

Release archives for Linux and Windows: `packaging/release/build.sh`.

## Run a node

Main and test start from the network bundle: `genesis.json`, `payment-suites/` and
`stake-suites/`. The bundle ships with every node release. Copy it into the data directory
first.

```
z0d --network main /var/lib/z0d 127.0.0.1:9930 0.0.0.0:9931 <seed host:9931#fingerprint>
z0d --network test /var/lib/z0d-test 127.0.0.1:19930 0.0.0.0:19931 <seed host:19931#fingerprint>
```

z0d prints the network and the genesis id at start. It writes the RPC token to
`<data dir>/rpc-token`.

```
curl -s -H "Authorization: Bearer $(cat /var/lib/z0d/rpc-token)" \
  -d '{"method":"getinfo","params":{}}' http://127.0.0.1:9930
```

A local dev chain needs no bundle: `z0d --network dev z0-dev-data`.

## Wallet

```
z0-wallet --wallet my.json create --network z0-main
z0-wallet --wallet my.json address
z0-wallet --wallet my.json sync --token-file /var/lib/z0d/rpc-token
z0-wallet --wallet my.json balance
z0-wallet --wallet my.json send --to <z01 address> --amount 1.5 \
  --token-file /var/lib/z0d/rpc-token --pa2-prover pa2-prover \
  --pa2-keys /var/lib/z0d/payment-suites/pa2-main
```

`create` prints the 24 recovery words once. Write them down. Exchanges and services run
`z0-wallet-rpc`, see `packaging/release/QUICKSTART.md`.

The desktop wallet is in [z0-Wallet](https://github.com/z0-Network/z0-Wallet). The QPoW miner is
in [z0-Miner](https://github.com/z0-Network/z0-Miner).

## Documentation

| Page | Contents |
|---|---|
| [Architecture](docs/architecture.md) | components, state and the life of a payment |
| [Consensus](docs/consensus.md) | blocks, proof families, difficulty, fork choice, finality |
| [Privacy](docs/privacy.md) | notes, encryption, what is public, network privacy |
| [Proofs](docs/proofs.md) | the STARK system, payment and stake circuits, suite pinning |
| [Staking](docs/staking.md) | private bonds, rewards, duties, penalties |
| [Issuance](docs/issuance.md) | block rewards, staking budget, fees, burns, treasury |
| [Running a node](docs/running-a-node.md) | build, node, RPC, systemd, wallet, exchanges |
| [Addresses](docs/addresses.md) | full and short addresses, registry, subaddresses |

## Test

```
cargo test --release -p z0-node -p z0-wallet
```

## License

MIT, see [LICENSE](LICENSE). Third party code keeps its own license, see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

https://z0.network
https://discord.gg/3CmJRzxSU4

# z0-wallet

The wallet core and two binaries: `z0-wallet` (command line) and `z0-wallet-rpc` (wallet server
for exchanges and services). The core is toolkit-independent; the desktop wallet is a thin shell
over it.

## Modules

1. `store`: the encrypted wallet file (Argon2id, AES-256-GCM; spending keys sealed separately).
2. `mnemonic`, `recovery`: the 24-word recovery phrase.
3. `scan`, `receive`: finds the wallet's notes, trial-decrypts payment outputs, tracks spends
   and reorganisations.
4. `send`, `prover`: input selection, spend witnesses, signatures, the local relation check and
   the external payment provers.
5. `light`, `headers`: light mode over public nodes with decoy witnesses and an own header chain.
6. `subaddress`, `payproof`, `viewkey`: subaddresses, payment proofs and view keys.
7. `stake`, `stake_daemon`, `vote_duty`: bonds, claims, unbonding and the staking daemon.
8. `wallet_rpc`: the HTTP API of `z0-wallet-rpc`.

## Place in the system

The wallet reads the chain from a z0d node and never validates consensus itself, except for the
header checks of light mode.

## Tests

`cargo test -p z0-wallet`. Documentation: `docs/wallet.md`, `docs/exchanges.md`.

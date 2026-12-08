# z0-qpow

Quantus-compatible QPoW work for z0 merged mining. The QPoW nonce is 512 bits; its high 256
bits must equal the z0 commitment (the child header's aux hash), so one search is both a Quantus
attempt and a z0 attempt.

## Main functions

1. The QPoW hash of a pre-hash and nonce, as Quantus computes it (Poseidon2 over Goldilocks).
2. The z0 target rule: with `H = floor(hash / 2^256)`, a seal meets target `T` if `H <= T`.
3. Relayed Quantus headers: the unsealed header, its QPoW nonce and a storage read proof of
   two `pallet_qpow` values, including the current difficulty (`relay`, `trie`).

## Place in the system

Used by `z0-mining` for the QPoW family and by the pool. Requires a Quantus node with the job
header patch in `patches/quantus/`.

## Tests

`cargo test -p z0-qpow`. The nonce hashes and the seal check are compared with reference values
from Quantus `qpow-math` (Quantus-Network/chain 75fe2ccc), stored in `testdata/quantus-vectors.txt`.

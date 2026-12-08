# z0-mining

Consensus rules of the header chain: merged-mining proofs, difficulty, time rules, cumulative
work, fork choice and parent anchoring. This crate is consensus-critical.

## Main types

1. `ChildHeader`: the fixed 181-byte z0 header; `body_root` binds the body to it.
2. `AuxPow`: SHA256d and Scrypt merged-mining proofs in the Namecoin format.
3. `Chain`: header chain and fork choice over `z0-ledger`; `submit` validates a block.
4. `AnchorSection`, `AnchorProof`, `BlockSeal`: parent-header relay and the anchor rules.
5. `U320`: exact arithmetic for targets and cumulative work.

## Place in the system

`z0-node` submits every block through `Chain`; the pool and the wallet's light mode use the
header rules (`headers`) without a ledger. QPoW seals are verified by `z0-qpow`.

## Tests

`cargo test -p z0-mining`. Merged-mining proofs and parent-data parsers are checked against
real parent-chain blocks and headers (`vectors/`, `tests/parent_fixtures/`); ASERT against saved
vectors (`vectors/asert-cases.txt`).

Specification: `docs/parent-chains.md`, `docs/parent-anchoring.md`.

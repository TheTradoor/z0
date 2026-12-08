# z0-ledger

The ledger state machine: note commitment tree, origin tree, spent nullifiers, anchor history,
finality, reward accounts, the address registry and branch changes, with a durable journal.

## Main types

1. `Ledger`: applies blocks in order against their parent state and refuses invalid ones.
2. The validation context of a payment, derived by the ledger itself: anchors, origin
   snapshots, heights and spent status are never taken from a submitter.
3. Finality: depth finality and staking-checkpoint finality per branch.
4. Governance: registry updates signed by the governance key set, with delay and cancel.

## Place in the system

Between the relations (`z0-relation`, `z0-stake`) and the chain (`z0-mining`). `z0-mining`
drives fork choice over it; `z0-node` persists blocks and serves witnesses from it.

## Invariants

1. A payment's anchor must be final on the block's own branch at its parent; the node's local
   finalized height is never used, so validity does not depend on which branches a node has seen.
2. Only refusals that are a fault of the block itself mark a block id invalid for good.

## Tests

`cargo test -p z0-ledger`.

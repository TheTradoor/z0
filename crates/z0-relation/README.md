# z0-relation

The note, capability and payment formats of z0 and the native check of the payment relation over
a private witness. The zero-knowledge circuits in `payment-air` prove the same relation; this crate
is the specification they are tested against.

## Main types

1. `RecipientCapability`: a receive identity (chain id, bindings, ML-KEM-1024 public key).
2. Notes and their commitments, nullifiers and openings (note versions 2 and 3).
3. `PaymentStatement`: the public part of a payment; the transport types carry the private
   witness to a prover.
4. Merkle paths, the append-only commitment frontier and the nullifier accumulator used by
   local checks.
5. Registry attachments: short-address registrations and public burns.

## Place in the system

`z0-ledger` builds the validation context of a payment and checks statements; `z0-wallet` builds
payments and runs the native check before proving; `z0-stake` reuses notes and origins. Anchors,
spent sets and snapshot parameters are always caller inputs.

## Tests

`cargo test -p z0-relation`. Reference encodings and recipient vectors under
`research/relations/` are produced by a separate Python implementation; the circuit modules
under `research/*-circuit/` are compiled into the tests as independent reference code.

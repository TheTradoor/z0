# z0-core

Integer monetary accounting for z0: amounts, the emission schedule of each network profile, the
60/30/10 split of the block subsidy and the epoch staking budget.

## Main types

1. `Amount`: atomic units (one Z0 is 100,000,000 atoms), checked arithmetic only.
2. `EmissionParams`: the schedule per profile (`dev()`, `main()`, `test()`): base subsidy,
   premine, founder schedule, supply cap and end height.
3. `SupplyState`, `EpochSupplyState`: issued, reserved and burned supply. Every rounding
   remainder goes to the miner; unearned staking is never issued.

## Place in the system

The lowest layer. `z0-ledger` applies the accounting per block, `z0-node` reports supply over
RPC and the explorer shows it. The crate does no I/O and holds no chain state: callers establish
block order, branch membership and staking evidence.

## Tests

`cargo test -p z0-core`. The golden vectors under `research/emission/` come from an independent
Python reference model (`research/emission/reference_model.py`).

Specification: `docs/issuance.md`.

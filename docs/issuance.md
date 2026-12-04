# Issuance

New Z0 enters circulation only through block rewards and staking claims, by rules every node
enforces. This page states the rules that the code fixes. Supply parameters are published with
the launch. Sources: `crates/z0-core/src/{emission,params,staking}.rs`,
`crates/z0-ledger/src/{issuance,registry}.rs`, `crates/z0-mining/src/treasury.rs`.

## Units

One Z0 is 100,000,000 atoms (8 decimals). Every amount in consensus is an integer number of
atoms, and every reward is a pure function of the block height. Rewards are defined per block,
so the 30 s block time sets only the wall clock pace of the schedule, never a total.

## Block reward

Each block at height h >= 1 has a base subsidy. It is split three ways
(`planned_allocation`):

| Share | Rule | Paid |
|---|---|---|
| Stakers | `floor(3 * s / 10)` | added to the epoch's staking budget, paid by claims |
| Development | `floor(s / 10)` | one note to the development capability fixed at genesis |
| Miner | `s - stakers - development` | one note to the capability the miner chooses |

The miner receives 60 percent plus every rounding atom. Each block is sealed by one of the
three proof families. Each family aims at a third of the blocks, so the miners of each family
receive about 20 percent of the base emission.

**Founders' reward.** The blocks of the first 3,153,600 heights (three years at 30 s) also pay
two founders' outputs. They are separate outputs in addition to the base subsidy: they do not
reduce the miner, staking or development shares. The amount per block is a fixed function of
the height and stops after height 3,153,600.

**Order and form.** A coinbase carries the miner note, the development note and the two
founders' notes, in this order, one per nonzero share. A share of zero has no note, and a note
of amount zero is invalid. Every reward note travels with its public opening (role, recipient
capability, amount, serial, blinding). Every node rebuilds each note from its opening and
requires the exact commitment. A block with an extra, missing, overpaid or redirected note is
invalid.

**Maturity.** Reward notes are recorded with the reward origin kind and can be spent only
20,160 blocks (7 days) after their block. The payment proof enforces this against the origin
tree without revealing which note is spent.

## Staking budget

The coinbase never pays stakers, because private stakers cannot be named in it. Instead
(`crates/z0-core/src/staking.rs`):

1. Each block adds its staking share to the budget `B_e` of its epoch (2,880 blocks). The
   budget is a counter: nothing is issued when it grows.
2. During epoch e + 1, each attesting bond of denomination D mints a claim of
   `floor(D * B_e / W_elig(e + 1))`. The claims for e never exceed `B_e`.
3. When epoch e + 2 begins, whatever remains of `B_e` is discarded. It is never issued,
   redirected or pooled.

A staking claim is a reward note with the same 20,160 block maturity. See
[staking.md](staking.md).

## Fees

The fee of a payment is public in its statement. The fees of every payment and stake
transaction in a block go to that block's miner: the miner note must equal the miner share plus
exactly the block's fees, less any registration burns (below). Fees move existing value and are
not issuance.

The wallet uses four standard fee steps: 0, 0.00001, 0.0001 and 0.001 Z0. The default is 0. A
node may set a minimum relay fee rate (`z0d --min-relay-fee`), which is 0 by default.

## Burns

On networks with note version 3 a payment can burn coins in public
(`crates/z0-ledger/src/registry.rs`):

* **Burn output.** An output to the chain's burn capability, a capability whose every part is
  a hash output, so no one holds a key for it. The payment's attachment carries the output's
  opening, and the ledger requires that the opening rebuilds the output's commitment.
* **Registration burn.** Registering a capability for a short address burns 0.01 Z0 out of the
  payment's fee. That part does not reach the miner.

The ledger counts burned coins separately from issued coins, lists every burn with its height
and payment, and never issues burned coins again.

## Parent chain revenue and treasury

Merged mining earns parent chain rewards as well. Consensus requires that the miner revenue of
every parent block used for a z0 seal goes to the z0 treasury in full
(`crates/z0-mining/src/treasury.rs`):

| Parent | Rule |
|---|---|
| AuxPoW parents (SHA256d and Scrypt) | the treasury outputs of the parent coinbase carry 100 percent of its output value |
| Anchor chains (DigiByte, Dogecoin, Quantus) | the anchor's coinbase pays that chain's registered treasury script 100 percent of its miner revenue |
| Quantus (QPoW) | the rewards preimage in the Quantus header is the treasury's, so the Quantus runtime pays the whole block reward to the treasury account |

A seal whose parent does not pay the treasury is not a valid z0 seal. Miners are rewarded in
Z0 only. The treasury scripts are genesis values. They can change only by a registry update
signed by the governance key set and activated no earlier than 20,160 blocks after inclusion. A
pool can mine a parent chain without sealing z0 and keep its parent reward, and then earns no
Z0.

## Auditing

Every rule above is checked from public data. z0d reports the totals: `getsupply` (issued by
role, burned, open staking budgets), `getissuance`, `getdevfund`, `getburns` and
`getblockinfo` for the rewards of each block. The explorer shows the same values.

Supply parameters are published with the launch.

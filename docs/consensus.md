# Consensus

z0 orders blocks by merged proof of work in three families and finalizes them with checkpoint
votes of private stake. This page states the rules of the main profile. Sources:
`crates/z0-mining/src/{header,work,chain,anchor,auxpow,treasury}.rs`, `crates/z0-qpow`,
`crates/z0-ledger/src/{lib,finality,stake}.rs`, `crates/z0-node/src/{profile,anchoring,votes}.rs`.

## Parameters

| Parameter | Main | Source |
|---|---|---|
| Block target | 30 s | `crates/z0-core/src/params.rs` |
| Proof families | 3 (SHA256d, Scrypt, QPoW) | `params.rs` |
| Per family target with all three mining | 90 s | `profile.rs` |
| Family active window | 2,880 blocks | `work.rs` `ACTIVE_WINDOW` |
| ASERT half life | 21,600 s (6 h) | `work.rs` `MAINNET_HALF_LIFE` |
| Header time ahead of local clock | at most 900 s | `work.rs` `MAINNET_FUTURE_LIMIT` |
| Median time window | 11 blocks | `work.rs` |
| Merged mining chain id | `0x7A30` | `profile.rs` |
| Depth finality | 60 blocks | `profile.rs` `FINALITY_DEPTH` |
| Payment window | 480 blocks | `profile.rs` `PAYMENT_WINDOW` |
| Anchor window | 1,440 blocks | `profile.rs` `ANCHOR_WINDOW` |
| Block size | 32 MiB | `profile.rs` `MAX_BLOCK_BYTES` |
| Proof size per payment or stake proof | 28 MiB | `profile.rs` |

## Blocks

A header is 181 bytes (`header.rs`, version 2):

```
version u32 | family u8 | parent [64] | height u64 | body_root [64] | time u64 | target [32]
```

`parent` is the 64 byte ledger id of the parent block. `body_root` commits to every byte of the
body: reward outputs and their openings, payments, stake transactions, relayed parent headers
and anchor declarations. `target` is the exact target of the header's family.

Two hashes are taken over the header. `SHA256d(header)` is the commitment a seal binds (the
merged mining commitment). `SHA3-512(header)` is the header commitment the ledger block id
binds. The family byte is inside both, so a seal of one family cannot be presented for another.

Per block limits (`crates/z0-ledger`):

| Item | Most per block |
|---|---|
| Payments | 256 |
| Attestations (including session key registrations) | 128 |
| Bond creations, exits and unbond requests | 32 |
| Equivocation evidence | 16 |
| Vote batches | 64, at most 256 KiB of votes |
| Vote evidence | 16 |
| Governance updates | 4 |
| Address registrations | 32 |

## Proof of work families

Each block is sealed by exactly one family. The miner of that block receives the block's miner
share.

| Family | Seal | Work check |
|---|---|---|
| SHA256d | AuxPoW: a parent coinbase that commits to the z0 merged mining root after the unique `fabe6d6d` marker, its merkle branch to an 80 byte parent header, and the chain branch to z0's slot | `SHA256d(parent header) <= target` |
| Scrypt | the same AuxPoW format with a Scrypt parent | `Scrypt(parent header) <= target` |
| QPoW | an unsealed Quantus header and a 64 byte nonce whose high 256 bits equal the z0 commitment | `floor(nonce hash / 2^256) <= target` |

The parent block winning its own chain is not required. A share is judged only against the z0
target, so a pool that merges z0 into its parent work earns z0 blocks at z0 difficulty. The
QPoW miner searches only the low 256 bits of the nonce, so every attempt is a Quantus attempt
and a z0 attempt at once.

Work of a block with target T is `floor(2^256 / (T + 1))`.

## Parent anchoring

Merged mining alone does not show that the parent block belongs to a real chain. z0 therefore
enforces anchoring from genesis (`anchor.rs`, `relay.rs`):

1. **Relay.** z0 blocks carry the headers of each approved parent chain. Every node checks
   their linkage, work and difficulty rule, so the z0 chain holds a light client view of each
   parent chain and every node sees the same view.
2. **Anchor.** Every seal must carry at least one anchor that passes all rules:
   * it names an active registry entry that lists the seal's family and the anchor's position
   * the anchored block is on the relayed best branch, at most `freshness_n` blocks below its
     tip, its time is within `max_tip_age` of the z0 header time, and its required difficulty
     is above a registered floor
   * the parent header uses exactly the bits that chain requires at that point
   * the anchor's coinbase pays that chain's treasury script its full miner revenue, and its
     BIP34 height is the anchor height plus one

An anchor sits either in **parent position** (the AuxPoW parent header is itself a block of
the registered chain) or in **co-child position** (another chain's block in the same merged
mining tree as z0, with its header, tree slot and paths).

The approved set of the main profile (`crates/z0-node/src/anchoring.rs`):

| Chain | Families | Positions | `freshness_n` | `max_tip_age` |
|---|---|---|---|---|
| DigiByte | SHA256d, Scrypt | parent | 20 | 7,200 s |
| Dogecoin | Scrypt | parent or co-child (merged mining id 98) | 5 | 7,200 s |
| Quantus | QPoW | parent | 25 | 7,200 s |

A Scrypt pool may use any parent, for example Litecoin, as long as Dogecoin sits in the tree as
a declared co-child anchor. When no parent position anchor passed, the network wide treasury
rule applies to the parent coinbase as well.

Anchoring is permissionless. No signature, template approval or registration of the miner is
involved, and no z0 reward depends on a parent block being found, published or confirmed.
Changes to the anchor set or to a treasury script are signed registry updates that take effect
no earlier than 20,160 blocks after inclusion (`crates/z0-ledger/src/governance.rs`). An update
cannot touch emission, fees, proof suites or any other consensus rule.

## Difficulty

Each family runs its own ASERT schedule (`work.rs`), anchored at the family's first block with
the genesis target of that family:

```
target = initial_target * 2^((t_parent - t_anchor - scheduled) / half_life)
```

computed in integers with a fixed point approximation of 2^x and clamped to the family's
easiest target. `scheduled` is the sum of the spacing in force at each block of the family:

```
spacing = 30 s * (families active at the parent)
```

A family is active when it produced a block among the last 2,880 blocks. The family mining the
next block always counts. With three families each aims at 90 s, with two at 60 s, with one at
30 s, so the chain keeps one block per 30 s however many families mine. A change in the number
of active families only changes later increments, so a target never jumps. One block moves a
target by at most a factor 2^(90 / 21,600).

**Return rule.** A family that stops mining gets easier as chain time passes. When it returns
after more than 2,880 blocks of absence, the time it was away is added to its schedule. The
block after the returning one is therefore judged at about the target the family left with,
and there is no burst of cheap blocks.

**Time.** A header time must be strictly greater than the median of up to 11 predecessors. A
header more than 900 s ahead of the node's clock is deferred, not invalid, and is reconsidered
later. A block stamped 900 s ahead eases the next target by about 2.9 percent.

## Fork choice

The score of a chain is the product over the families of `base_f + W_f`, where `W_f` is the
family's cumulative work and `base_f` is the work of its initial target (`chain_score`).
Ordering by the product equals ordering by the geometric mean of the family works. An attacker
with one family must outgrow the honest chain's normalized growth in every family, which needs
about three times the honest hash rate of that one family.

A side branch replaces the tip only:

1. if it does not reorganize at or below the node's finalized height
2. if its highest justified checkpoint is higher, or equal with a strictly higher score
3. after the ledger has re-validated every block of the branch

Ties keep the current tip. Before checkpoint finality is active, rule 2 is the score alone.

## Finality

A node's hard finality height is

```
finalized = max(F_ckpt, tip - 60)
```

where `F_ckpt` is the height of the latest final checkpoint on its best chain (`votes.rs`).
Nothing at or below `finalized` is ever disconnected. Payment anchors must be at or below the
branch's own final height, computed from the block's ancestry and not from local node state,
so a block is valid or invalid on every node alike.

### Checkpoint finality

| Parameter | Main |
|---|---|
| Active from height | 28,800 |
| Checkpoint interval N | 10 blocks |
| Session key period K | 360 blocks |
| Registration lead R | 8 periods |
| Vote delay d, window V | 1, 120 blocks |
| Quorum | 2/3 of eligible stake |
| Evidence window | 7 epochs |

The activation height is the first epoch boundary at which a bond made from matured mined coins
can vote: 20,160 blocks of reward maturity plus 3 epochs of 2,880 blocks. Before it, finality is
the depth rule alone.

**Checkpoints.** Checkpoint `C_s` is the block at height `s * N`. Its id binds the chain, the
slot and the block ids of `C_s` and `C_(s-1)`, so a vote names a branch and not just a height.

**Voters.** A bond takes part through session keys. For each key period q, a bond registers a
fresh ML-DSA-87 session key with a stake proof (an attestation with the session key duty of q).
The proof shows an eligible bond without saying which, and the registration pays no reward.
Registrations for q are accepted in the 8 periods before q, so a day of keys can be proven
ahead. A session key's weight is its bond's public denomination. A key that repeats an earlier
key of the same period gets no index.

**Votes.** A vote signs the link `s -> t` between two checkpoints:

```
m = H("z0.finality.vote.v1", chain, period, s, id_s, t, id_t)
```

with ML-DSA-87 under the context `z0 finality vote v1`. Votes for target t are valid in blocks
from `t*N + 1` to `t*N + 120`. The source must be justified on the branch.

**Quorum.** A link is a supermajority when the counted keys hold at least 2/3 of W, where W is
the largest eligible weight of the epochs whose blocks may register keys for that period. W is
the full eligible stake, never the registered stake, so an absent staker counts against the
quorum and not in favour of it. When `s -> t` first reaches the quorum, t becomes justified. If
`t = s + 1`, s becomes final.

**Offences.** Within one key period a session key may not sign two links with the same target
slot and different targets (double vote), nor links `s1 -> t1` and `s2 -> t2` with
`s1 < s2 < t2 < t1` (surround vote). A block that carries such a vote from its own branch is
invalid. Evidence of an offence signed on different branches is accepted for 7 epochs and
ejects the key: its later votes are ignored and its weight stays in the denominator. Messages,
not signature bytes, are compared, because ML-DSA signing is randomized. Being offline is never
an offence. Penalties on the bond itself are described in [staking.md](staking.md).

### What finality guarantees

**Safety.** Two conflicting checkpoints can both be final only if keys holding at least 1/3 of
the quorum denominator signed conflicting votes. Inside one key period such votes are signed by
one session key and are provable from the messages alone. Session keys of different periods are
unlinkable by design, so an attack that splits its conflicting votes across a key period
boundary is not provable. The depth rule stays underneath in every case: no block deeper than
60 blocks below the tip is ever reorganized on a running node.

**Assumption.** Checkpoint safety holds while less than 1/3 of the eligible stake signs
conflicting votes. Liveness of checkpoints needs at least 2/3 of the eligible stake online and
its votes included within the vote window. Without a quorum, checkpoints stop advancing and the
depth rule keeps finalizing.

**Scope.** Checkpoints protect nodes that follow the chain. A node syncing from scratch selects
by score and recomputes finality from the votes inside the chain it downloads, as a proof of
work node does.

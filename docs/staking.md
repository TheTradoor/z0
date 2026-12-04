# Staking

Holders of Z0 can lock coins in private bonds. Bonds attest one checkpoint per epoch, earn a
share of the staking budget, and vote on checkpoint finality. A bond's owner stays hidden: the
chain sees bonds of standard sizes and proofs that some eligible bond acted, never which one.
Sources: `crates/z0-stake`, `crates/z0-ledger/src/{stake,finality}.rs`, `crates/z0-core/src/{params,staking}.rs`,
`crates/z0-wallet/src/{stake,stake_daemon}.rs`.

## Parameters

| Parameter | Main | Source |
|---|---|---|
| Epoch | 2,880 blocks (24 h) | `crates/z0-core/src/params.rs` |
| Bond denominations | 100, 1,000, 10,000, 100,000 Z0 | `crates/z0-stake/src/params.rs` `DENOMINATIONS_V3` |
| Minimum stake | 100 Z0 | the smallest denomination |
| Activation delay | 2 epochs | `ACTIVATION_DELAY_EPOCHS` |
| Unlock wait after an unbond request | 7 epochs | `UNLOCK_LAG_EPOCHS` |
| Reward maturity | 20,160 blocks (7 days) | `params.rs` |
| Attestation window | from 60 blocks after the epoch start to its end | `crates/z0-ledger/src/stake.rs` |
| Claim window | the epoch after the budget's epoch | `crates/z0-core/src/staking.rs` |
| Session key period | 360 blocks | `crates/z0-node/src/profile.rs` |
| Staking share of each block's base subsidy | 30 percent | `crates/z0-core/src/emission.rs` |

The test network uses the same values. Development networks may use shorter epochs and
maturities, and their relation parameters are pinned in their own stake suite manifest.

## Bonds

A bond is a note of its own kind in the note tree, with an opening and commitment domain that
cannot be confused with a payment note. It commits to its denomination, its activation epoch,
an owner key binding, a voting key binding and a binding of a stake secret k chosen fresh for
each bond.

**Any amount.** The protocol accepts bonds of the four denominations. The wallet turns any
amount at or above the minimum into bonds (`z0-wallet stake --amount X`): it takes the largest
denomination that fits, repeatedly, up to 16 bonds per action, and leaves the remainder liquid.
37,450 Z0, for example, becomes 3 x 10,000, 7 x 1,000 and 4 x 100, with 50 Z0 left in the
balance. The wallet shows the bonds of one action as one position. Nothing on chain links them.

Standard sizes are what keeps a bond private. A bond's denomination is public whenever it acts,
because the reward and the vote weight depend on it. With a few common sizes an attestation
says only that one bond of that size acted.

**Open ended.** Bonds have no term. A bond earns from its activation until its owner asks to
unbond.

## Life of a bond

Let c be the epoch in which the bond is created and E the epoch in which the unbond request is
mined.

| Epoch | Event |
|---|---|
| c | **Creation.** Ordinary notes are spent into one bond. Inputs must sum exactly to the denomination plus the fee (there is no change output), so the wallet first pays itself a note of the exact size. The proof must be made for epoch c: a creation that misses its epoch is proven again. Public: input nullifiers, bond commitment, denomination, creation epoch, fee. |
| c + 2 | **Active.** The bond counts in the eligible weight and may attest and register session keys. |
| any epoch E | **Unbond request**, signed with the owner key. The attestation of E is still allowed and paid. Public: the denomination, the bond's end tag, E. No fee. |
| E + 1 | The bond leaves the eligible weight, can no longer attest or register keys, and earns nothing. |
| E + 1 to E + 7 | **Unlock wait.** The coins stay locked and the bond can still be punished. |
| from E + 8 | **Exit.** One proof returns the denomination minus the fee as an ordinary note, with no further maturity. There is no deadline. |

From a click on Unstake to spendable funds is therefore 7 to 8 days. A request cannot be
cancelled. To stake again, exit and create new bonds, which become active two epochs later.

The ledger records each request's end tag in the **ended set**, a sorted Merkle set (depth 32)
whose root at each epoch enters that epoch's attestation context. An attestation or
registration proves that its bond's end tag is not in the set.

## Eligible weight

```
W_elig(e) = sum D of bonds with activation <= e
          - sum D of unbond requests with leave epoch <= e
          - weight of slashed bonds
```

It is a plain sum over public records and is fixed before epoch e starts. It is the
denominator of rewards and of the finality quorum.

## Attestation and rewards

Once per epoch E (E >= 1), each active bond attests the epoch's checkpoint, the block at the
first height of E. The attestation is accepted in blocks of epoch E from 60 blocks after its
start, so the checkpoint is already depth final. The proof shows that one eligible bond, active
and not ended, signed with its voting key. It publishes:

* the vote nullifier `H(chain, k, epoch, duty)`, one per bond, epoch and duty
* the equivocation tag (below)
* the claim: a public reward opening to a fresh capability of the owner's wallet

The claim amount is exact:

```
claim = floor(D * B_(E-1) / W_elig(E))
```

where `B_(E-1)` is the staking budget of the previous epoch: 30 percent of the base subsidy of
every block of that epoch, accumulated as a counter. The coinbase never pays stakers. Claims for
an epoch are accepted only during the next epoch, and their sum never exceeds the budget. The
part of the budget that is not claimed in time is never issued.

A claim note is a reward note. It becomes spendable 20,160 blocks (7 days) after it is paid,
like a mined reward. After the first week, one reward becomes spendable each day.

## Duties

| Duty | How often | Paid |
|---|---|---|
| Checkpoint attestation | once per epoch | the claim |
| Session key registration | once per key period of 360 blocks (8 per day), once checkpoint finality is active | no |
| Finality votes | for each checkpoint, with the period's session key | no |

The wallet's staking daemon (`z0-wallet staking-daemon`, or auto attest in the desktop wallet)
does all of this. It holds the voting key and the stake secret k, never the owner key or the
spending keys: it cannot unstake and cannot move coins. It sends each attestation and
registration at its own random height inside its window, so the bonds of one wallet are not
linked by timing.

## Penalties

**Offline is never punished.** A bond that does not attest loses that epoch's reward and
nothing else. A bond that does not vote is simply absent from the quorum numerator.

Only provable double voting is punished.

**Double attestation.** Each bond has a stake secret k in GF(p), p = 2^255 - 19. An attestation
for (epoch, duty) publishes

```
t = a + c * k mod p
a = H_wide(mask domain, chain, k, epoch, duty)
c = H_wide(challenge domain, chain, epoch, duty, checkpoint id)
```

Two attestations of one bond for the same epoch and duty that name different checkpoints share
the vote nullifier and give `k = (t1 - t2) / (c1 - c2)`. Anyone may submit the pair as evidence.
The ledger checks k against the shared vote nullifier and then:

* puts the bond's exit tag `H(chain, k)` in the slashed set, so the bond can never exit and is
  forfeited in full
* refuses every later vote nullifier derived from k
* removes the bond's weight from the eligible weight

Session key registrations are attestations with a per period duty, so registering two keys
for one period with different checkpoints is the same offence. The evidence identifies the
bond's secret, not its owner or its other actions.

The 7 epoch unlock wait exists for this rule: every attestation of a bond can be answered with
evidence before the bond is able to exit.

**Double and surround votes.** A session key that signs a double vote or a surround vote within
its period ([consensus.md](consensus.md)) is ejected on that branch: its later votes are
ignored and its weight stays in the denominator. The bond is not forfeited for a vote offence,
because a session key cannot be linked to its bond.

Rewards already claimed are not voided by a penalty.

## Limits

Per block: 128 attestations and registrations, 32 bond creations, exits and unbond requests,
16 pieces of equivocation evidence. Bond creations and exits pay fees to the miner. Attestations,
registrations and unbond requests pay none.

## Privacy

Public: each bond's denomination, creation and activation epochs, unbond requests with their
end tags, eligible weight, epoch budgets, claim amounts and vote tallies. Private: who owns a
bond, which bond made a given attestation, registration or vote, and where rewards are spent.

An unbond request is linked to its own exit by the end tag and to nothing else. A distinctive
set of sizes created or ended together in a quiet epoch may still suggest one staker. The
change of the eligible weight per epoch is public in any case.

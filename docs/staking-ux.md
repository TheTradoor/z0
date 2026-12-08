# Staking UX: any amount, flexible unstaking, reward maturity

Status: design record of 2026-11-30. Open-ended bonds and any-amount staking are implemented
(section "Status as built" at the end). Everything else marked **[proposal]** is not
implemented and is an open decision (section 8) that, where the text says so, also includes
a cryptographic question. "Any amount" means the wallet splits an amount into bonds of 100,
1,000, 10,000 and 100,000 Z0, and a remainder below 100 Z0 stays unstaked. Where this document
says "slashed", the implemented rule at launch is: attestation equivocation removes the bond
from staking and returns its coins through a normal exit, and conflicting checkpoint votes eject
the session key. No coins are taken.
Measured numbers are cited; estimates are marked as estimates.

Sources: `docs/staking-proposal.md` (D1-D14, P1-P6 status), `docs/finality-design.md` ("S2a as
built", section 2.5), `docs/issuance.md` (mainnet emission v2), `docs/mainnet-plan.md`, `docs/wallet.md`
("Staking", the Stake page), `crates/z0-stake/src/params.rs`, `crates/z0-ledger/src/stake.rs`,
`crates/z0-relation/src/origin.rs`, `crates/z0-wallet/src/{stake.rs,send.rs,bin/z0-wallet.rs}`,
`stake-air/DESIGN.md` (measured stake proofs, section 9.0.1 parameters), `payment-air/src/suite.rs`.

Mainnet values used throughout: 30 s blocks, **epoch = 2,880 blocks = 24 h**, **reward maturity
M = 20,160 blocks = 7 days**.

---

## 0. Short answers to the project's three questions

1. **"Why a limit, why fixed buttons?"** There is no limit on how much you stake, only on the
   *shape* of one bond. Every bond must be one of a few public sizes, because the size is the one
   thing a private bond shows in public. If every bond had its own amount, that amount would work
   like a name tag and link everything the bond does. **You can still type any amount:** the
   wallet can split it into standard bonds for you and show one "staked" figure (section 2). The
   buttons are a wallet choice, not a protocol need. This part can be built now.
2. **"When do I get my funds back?"** Today: at the end of the term you picked plus 9 days, so
   **38-39 days at the shortest (30-epoch term)**, up to 368-369 days, with no early exit.
   Decided for mainnet (2026-11-30): **no terms.** A bond stays staked as long as you want.
   Click Unstake at any time; the bond earns until the end of that epoch, then waits 7 epochs,
   and the funds return **7 to 8 days after the click**. The wallet shows the exact date before
   you confirm (section 3).
3. **"Same 1-week maturity as miners?"** Today yes: each daily reward is spendable 7 days after
   it is paid, so after the first week a reward becomes spendable every day. Proposed: **a staking
   reward is spendable 24 hours after it is paid**. The stake itself is the locked collateral, so
   the week adds little. A weekly batched payout is not recommended (section 4).

---

## 1. How staking works today (plain language)

**Bonds.** Staking means locking coins in a *bond*. A bond has a fixed size (denomination) of
**1,000, 10,000 or 100,000 Z0** and a fixed term of **30, 90, 180 or 360 epochs**
(`DENOMINATION_COINS`, `TERM_MENU_EPOCHS` in `z0-stake/src/params.rs`). One epoch is one day
on mainnet. The size and the term are public when the bond is created; the owner is not. To stake
30,000 Z0 you create three 10,000 bonds.

**The job.** Once per epoch, each bond *attests*: it proves, without saying which bond it is,
that it is an eligible bond, and signs that epoch's checkpoint. With checkpoint finality (S2) each
bond also registers a fresh voting key once per key period (hourly by default) and signs votes
with it. The wallet's staking daemon does all of this by itself while it is running.

**Rewards.** 30% of every block's base subsidy goes into that epoch's staking budget `B`. A bond
of size `D` that attests in epoch `E` receives `floor(D * B_{E-1} / W_elig(E))`, where `W_elig` is
the total size of all eligible bonds. The reward is paid in the attestation itself, as a new note
to a fresh address of your wallet. At launch the budget is about 4.013 Z0 x 2,880 blocks =
**11,557 Z0 per day** for all stakers together. Illustration: with 5,000,000 Z0 staked, a
1,000 Z0 bond earns about 2.31 Z0 per day. A reward note is spendable after the reward maturity:
20,160 blocks, 7 days. The share of a bond that does not attest is never issued to anyone.

**Offline.** Missing an epoch loses that epoch's reward and nothing else. Only signing two
different things with the same bond (running the same staking keys on two machines) is punished:
the bond is removed from staking and its coins come back through a normal exit.

**Getting the funds back.** A bond created in epoch `c`:

- becomes active in epoch `c + 2` (activation delay, `ACTIVATION_DELAY_EPOCHS = 2`);
- attests for exactly `term` epochs: `c + 2 ... c + 1 + term`;
- unlocks at epoch `c + 2 + term` and earns nothing from then on;
- can exit from epoch `c + 2 + term + 7` (`UNLOCK_LAG_EPOCHS = 7`, the evidence window);
- the exit returns `D - fee` as an ordinary note with no further maturity.

There is no early exit and no renewal: to keep staking, you exit and create a new bond, which
earns nothing for the 7 lag days plus the 2 activation days.

### Worked timeline, mainnet, one 30-epoch bond

Day 0 is the day you click Stake. "Day 1-2" means it depends on the time of day you staked.

| When | Epoch | What happens |
|---|---|---|
| Day 0 | `c` | Bond creation is proven (about 30 s on a CPU) and mined. The coins are locked. |
| Day 1-2 | `c + 2` starts | The bond is active. First attestation, sent at a random time in the first 12 hours of the epoch. **First reward paid.** |
| Day 8-10 | | The first reward is spendable (7 days after it was paid). From here one reward becomes spendable every day. |
| Day 1-2 to day 31-32 | `c + 2 ... c + 31` | 30 attestations, 30 rewards. |
| Day 31-32 | `c + 32` | Unlock. The bond stops earning. |
| **Day 38-39** | `c + 39` starts | **Exit allowed.** One exit proof returns the 1,000 / 10,000 / 100,000 Z0 (minus the fee). |
| Day 38-40 | | The last reward becomes spendable. |

| Term | Earning days | Funds back after |
|---|---|---|
| 30 epochs | 30 | 38-39 days |
| 90 epochs | 90 | 98-99 days |
| 180 epochs | 180 | 188-189 days |
| 360 epochs | 360 | 368-369 days |

A longer term pays the same daily reward as a short one. Today the only reason to pick a long
term is to avoid the 9 idle days of re-staking.

---

## 2. Any-amount staking without losing privacy

### 2.1 Why the chain itself cannot take arbitrary amounts

1. **The amount would be a name tag.** A bond's size is public every time the bond acts: at
   creation, in every daily attestation (the public reward amount is `floor(D*B/W)`, which gives
   `D` away), in every key registration and vote (the vote's weight), and at exit. With three
   sizes, an attestation says only "one of the many 10,000 bonds". With a size of 37,450 it says
   "the 37,450 bond" every day and every hour. That links all of the bond's epochs, defeats the
   hourly key rotation (finality-design, "Unlinkability"), ties the exit to the creation, and
   shows the holder's exact stake.
2. **The quorum needs public weights.** Finality counts votes holding at least 2/3 of `W_elig`,
   and `W_elig(e)` is computed by every node as a plain sum over the public bond registry
   (`z0-ledger/src/stake.rs`). Rewards use the same sum. Hiding the size instead of fixing it
   would require adding up hidden numbers from many independent provers. That needs an
   aggregation primitive the architecture excludes (staking-proposal section 3.1: no aggregate key, no
   new VRF) and would also hide claim amounts, which would end the public check
   `Sum claims(e) <= B_e`.
3. **So the choice is public-and-standard or hidden-and-unsummable.** Fixed denominations are the
   first: the public value carries almost no information, and the anonymity set of a bond is
   every bond of its size.

### 2.2 Auto-split: the same experience, built in the wallet [proposal]

The user types an amount. The wallet:

1. takes the largest denomination that fits, repeatedly (greedy; with sizes that are each ten
   times the previous one, this gives the fewest bonds);
2. stops at the bond cap (2.4) by dropping the smallest bonds first;
3. leaves the remainder liquid and says so ("37,400 Z0 staked, 50 Z0 stays in your balance");
4. offers lighter alternatives when they exist (round down to fewer bonds, or round up);
5. creates the bonds one after another in the background and shows them as **one position** with
   one staked figure, one reward figure and one Unstake button.

"Add" is the same action again: more bonds, shown in the same total. Nothing on the chain knows
that the bonds belong together.

What the user can still notice: a remainder below the smallest denomination stays liquid; a stake
made of many bonds takes longer to set up; and unstaking works in whole bonds (section 3.5).

### 2.3 Denominations [proposal]

| Size | Verdict | Reason |
|---|---|---|
| 100,000 / 10,000 / 1,000 | keep | adopted (D6) |
| **100** | **add on mainnet, as the minimum stake** | Lets small holders stake and makes the remainder small (under 100 Z0). Probably the most populated class, so its anonymity set is good. Its cost is real, see 2.4, so it comes with the class cap below. |
| 10 | **do not add** | A 10 Z0 bond costs the network exactly as much as a 100,000 Z0 bond (same proofs, same block space, no fee on attestations) and earns almost nothing. Its only gain is a remainder under 10 instead of under 100. |
| 1,000,000 | not now | It would save whales some proofs, but the class would hold very few bonds, and a tiny class is a fingerprint. |

Each new size also splits the anonymity sets, so the list must stay short.

**The scarce resource is bond count, not coins.** Every bond needs its own proofs (one bond per
proof is the privacy rule, D6) and attestations and registrations pay no fee. A block takes at
most 128 attestation-class transactions (`MAX_BLOCK_ATTESTATIONS`; registrations are
attestations), in 2,820 of the 2,880 blocks of an epoch. That is 360,960 a day: about **14,400
bonds network-wide with hourly keys** (25 proofs per bond and day), about 40,100 with the
360-block key period, and fewer once a block size limit applies. Someone holding 1,000,000 Z0 could create 10,000 bonds of 100 Z0, be paid for it, and
fill most of that. Safety valve **[proposal]**: a public cap on the number of active bonds per
denomination class (bond sizes are public at creation, so the ledger can count them), set so
that all classes together fit the block limits. When the 100 class is full the wallet says so
and proposes 1,000. If capacity is still tight after proof compression, the fallback is to make
the 100 class attest-only (one proof a day, no vote weight).

### 2.4 Costs, and the bond cap

Per bond, with the dedicated stake circuits (`stake-air`, mainnet candidate parameters; sizes and
peak memory from the launch measurements, prove times from `docs/why-z0.md` section 6, one CPU
prover, keys from the cache):

| Proof | How often | CPU prove time | Size | Peak RAM |
|---|---|---|---|---|
| Bond creation (1 input) | once | 30.4 s | 1.45 MB | 1,175 MiB |
| Bond creation (2 inputs) | once | not measured there | not measured there | 1,583 MiB |
| Attestation + reward | once per epoch (day) | 31.9 s | 1.80 MB | 1,363 MiB |
| Key registration | once per key period: 24 a day with hourly keys | not measured separately | same class as an attestation, 1.80 MB | about as an attestation |
| Unbond request | once | not measured there | not measured there | 1,371 MiB |
| Exit | once | 41.0 s | 1.89 MB | 1,425 MiB |

Key generation no longer adds memory on top: the first exit with an empty key cache peaks at
1,443 MiB. A payment, for comparison, is 1.92 MB (1 input, 2 outputs, 1,738 MiB), 2.12 MB (2x2)
or 2.76 MB (8x2, 5,369 MiB).

So a bond costs **25 proofs a day** with hourly keys, and the registrations dominate. The main
profile as built sets the key period to 360 blocks (`z0-node/src/profile.rs`), which is 3 hours at
30 s blocks: 8 registrations, so **9 proofs a day**. The tables below use hourly keys, the project's
target once the compressed stake suite exists. Every node stores and verifies them (about 0.8 s
each for an attestation). The S2b target is a proof of at most 400 KB.

**Example: the user types 37,450 Z0.**

| Plan | Bonds | Staked | Liquid | Proofs per day (hourly keys) | Chain per day (1.80 MB proofs) | at 400 KB |
|---|---|---|---|---|---|---|
| Today's sizes only: 3x10,000 + 7x1,000 | 10 | 37,000 | 450 | 250 | 0.45 GB | 100 MB |
| **With 100: 3x10,000 + 7x1,000 + 4x100** | **14** | **37,400** | **50** | **350** | 0.63 GB | 140 MB |
| With 100 and 10: ... + 5x10 | 19 | 37,450 | 0 | 475 | 0.85 GB | 190 MB |
| Round down: 3x10,000 | 3 | 30,000 | 7,450 | 75 | 0.13 GB | 30 MB |
| Round up: 4x10,000 (needs 2,550 more) | 4 | 40,000 | 0 | 100 | 0.18 GB | 40 MB |

For the 14-bond plan:

- **Setting up:** 14 creation proofs, about 7 minutes on a CPU (30.4 s each), 20 MB
  on chain. Today each bond also needs a prepared note of exactly `D + fee` (see below).
- **Every day:** 350 proofs, 0.63 GB on chain. On a CPU that is hours of proving a day (about
  32 s per proof, `why-z0.md` section 6). With the 360-block key period it is 126 proofs and
  0.23 GB.
- **Where the cost comes from:** the four 100 Z0 bonds are 1% of the stake and 29% of the proofs.
  The seven 1,000 bonds are 19% of the stake and 50% of the proofs. The three 10,000 bonds are
  80% of the stake and 21% of the proofs.
- **Rewards:** 14 reward notes a day, about 5,100 a year. A payment spends at most 4 notes, so
  the wallet must sweep them together in the background (section 6.4).
- **Unstaking everything:** 14 exit proofs, about 10 minutes on a CPU (41 s each), 26 MB.

**Bond cap [proposal].** At most **16 bonds per Stake action**; above **8** the wallet shows the
daily cost and the lighter alternatives before it continues; above **32 active bonds in one
wallet** it warns on the Stake page. These are wallet rules. The chain cannot enforce a limit per
person, because it does not know who owns a bond. For 37,450 the wallet offers "37,400 in 14
bonds" and, as lighter choices, "37,000 in 10 bonds", "30,000 in 3 bonds" and "40,000 in 4 bonds
(add 2,550 Z0)".

**A later option: merging.** A `BondMerge` transaction (ten bonds of one size become one bond
of the next size, without leaving the eligible set) would let long-term stakers shrink their
bond count. It is not needed for the first version.

### 2.5 What auto-split leaks, honestly

- **The set of sizes created together.** Fourteen creations of sizes 3x10,000 + 7x1,000 + 4x100
  in one epoch suggest one staker with 37,400 Z0, when few others stake that day. The total new
  stake per epoch is public in any case (`W_elig` changes). Mitigations: creations are sent
  through the Dandelion stem at random heights; an optional "spread over several days" for large
  stakes; and round amounts leak least.
- **The same set at unstaking.** The 14 unbond requests can be matched to the 14 creations if
  the set is distinctive. Mitigations: requests are batched per epoch, and "Unstake privately"
  spreads them over up to 7 epochs (section 3.4).
- **Nothing in between.** Attestations, registrations and votes of the 14 bonds are not linked to
  each other or to the creations, as long as the daemon keeps sending each one at its own random
  time (it does: `stake_daemon.rs`, the registration queue).

### 2.6 The exact-note problem (today) and its fix

Bond creation has **no change output**: its inputs must sum to exactly `D + fee`
(staking-proposal P1), and the wallet uses one input. A payment always has exactly two outputs,
the recipient's and the change (`z0-wallet/src/send.rs`). So today each bond needs one
send-to-self that makes a note of exactly `D + fee`, and the next one must wait until the change
is final. Fourteen bonds are fourteen self-payments plus fourteen creations, in sequence.

- **Wallet-only, now:** a resumable queue does this in the background (self-payment, wait for
  finality, create, next). It is slow under the depth rule and quick once checkpoints finalize in
  2-3 blocks.
- **Mainnet relation v3 [proposal]:** bond creation gets one optional change output (an ordinary
  note with an encrypted envelope, as the exit output already has). One proof per bond, no
  preparation. A creation of several bonds in one proof would be faster still, but it publishes
  the whole set of sizes as one transaction; decide it with the cryptographer.

---

## 3. Open-ended bonds: unstake at any time, 7-epoch unlock wait

**Decision (2026-11-30): no fixed bonding terms.** A bond stays staked as long as its owner
wants. The owner can ask to unbond at any time. After the request there is an unlock wait of
7 epochs (7 days), then the coins return. This section is the design for that decision. It is a
consensus change for the mainnet relation (3.6); the dev network keeps its fixed terms.

### 3.1 Today versus the decision

| | Today (dev, relation v2) | Decided (mainnet, relation v3) |
|---|---|---|
| Term | chosen at creation from 30 / 90 / 180 / 360 epochs, public | none |
| End of the bond | fixed at creation: `unlock = activation + term` | when the owner sends an **unbond request** |
| Exit allowed | from epoch `unlock + 7` | from 7 full epochs after the request's epoch |
| Early exit | impossible | not needed: the request can be sent at any time |
| Staying staked | exit, create a new bond, 9 idle days | do nothing |
| Funds back | 38-39 days at least | **7 to 8 days after the click** |

### 3.2 The life of an open-ended bond (the precise rules) [proposal]

Epoch `c` is the creation epoch, `E` the epoch in which the unbond request is mined, `U = 7`.

1. **Creation** in epoch `c`: as today, without a term. Public: the bond commitment, the size
   `D`, the creation epoch. The bond is **active from epoch `c + 2`** (unchanged activation delay).
2. **Active**, for as long as the owner likes: one attestation and reward per epoch, key
   registrations and votes. Nothing renews and nothing expires.
3. **Unbond request**, mined in epoch `E`. It may come at any time after creation, also before
   activation. All requests mined in epoch `E` take effect together at the **epoch boundary**,
   the first block of `E + 1`.
4. **Duties and rewards stop at that boundary.**
   - The attestation of epoch `E` is still allowed, before or after the request, and pays its
     reward as usual. It is the bond's last reward.
   - From epoch `E + 1` the bond cannot attest and cannot register new voting keys: both proofs
     must show that the bond is not in the *ended set*, and the context of epoch `E + 1` contains
     every request of epoch `E`.
   - The bond's size leaves `W_elig` from epoch `E + 1`. So it no longer dilutes the other
     stakers, and it no longer counts in the finality quorum.
   - One tail: voting keys that the bond registered during epoch `E` for periods of `E + 1`
     (registrations are proven up to a day ahead) stay valid until they run out. Votes signed with
     them still count and are still punishable. An honest wallet may use them or not; nothing
     depends on it. The quorum denominator of those periods already takes the larger `W_elig` of
     the two epochs (finality-design, "Denominator"), so the tail cannot push a quorum below 2/3
     of the real stake.
5. **Unlock wait: epochs `E + 1 ... E + 7`.** The coins are locked and earn nothing. The bond is
   **still slashable for the whole wait** (3.3).
6. **Exit, from the first block of epoch `E + 8`.** The owner's exit proof returns `D - fee` as an
   ordinary note with no further maturity. There is no deadline: an exit can be sent at any later
   time.

Formulas the ledger uses:

- `W_elig(e)` = Sum `D` of bonds with `activation <= e`, minus Sum `D` of requests mined in an epoch
  `< e`, minus slashed sizes. It is still a plain sum over public records and still fixed before
  epoch `e` starts.
- A request is valid in a block of epoch `E` only if it was proven for epoch `E` (the same rule
  as bond creation: a request that misses its epoch is proven again).
- An exit for an end tag recorded in epoch `E` is valid at epoch `>= E + 1 + U`.

### 3.3 The slashing window during the unlock wait

- **Why there is a wait.** Punishment is the forfeiture of the bond, and that works only while
  the bond exists. Equivocation evidence is accepted for U = 7 epochs after the offence (D5,
  finality-design section 2.5). The safety argument for finality is "two conflicting final checkpoints
  need at least 1/3 of the stake to commit a provable offence and lose its bond". If stake could
  leave at once, an attacker would vote, leave, and equivocate for free. Conflicts can surface
  late, for example after a network partition heals.
- **What is covered.** The last attestation is in epoch `E` and the exit opens at `E + 8`, so
  every attestation has at least 7 full epochs of evidence time. This matches today's rule
  (`UNLOCK_LAG_EPOCHS = 7` after the last attesting epoch).
- **During the wait a slash works exactly as before.** Evidence of a double attestation reveals
  the bond's stake secret, from which every node derives the bond's end tag; the ledger marks it
  slashed and refuses the exit for ever (the existing exit-tag rule). From S2b, an offence by a
  voting key adds the bond's slash handle to the slashed set, and the exit proof must show that
  none of the bond's handles is in it.
- **One edge for the cryptographer.** The pre-registered voting keys of rule 4 can sign until the
  end of epoch `E + 1`, which leaves 6 epochs, not 7, before the exit opens. Two clean fixes
  exist: accept 6 epochs for that tail, or open the exit one epoch later (`E + 9`, funds back in
  8 to 9 days). **Recommended: keep the project's 7 epochs and accept 6 for the tail**, subject to
  review (question C1 of `finality-design.md` covers the same boundary).
- **Old keys after the exit.** A former staker's keys can still sign old checkpoints. z0 limits
  that damage because votes count only inside proof-of-work blocks (staking-proposal section 6.1). That
  is why a week can be enough where pure proof-of-stake chains use three or four.

| Chain | Wait to get stake back | Notes |
|---|---|---|
| Cosmos Hub | 21 days | unbonding period, slashable throughout |
| Polkadot | 28 days | |
| Ethereum | variable | an exit queue limited by churn (minutes when empty, weeks under load), then about 27 hours, then the withdrawal sweep (days) |
| Solana | about 2-3 days | until the end of the epoch |
| Cardano | none | stake is never locked and never slashed |
| Dusk | short | to my knowledge stake waits about 2 epochs (4,320 blocks) to become active, and unstaking has no long unbonding period |
| Decred | no voluntary exit | a ticket matures 256 blocks (about 20 h), votes at a random time (about 28 days on average, expiry after about 142 days), and its funds are spendable 256 blocks later |
| z0 today | term (30-360 days) + 9 days | no early exit |
| **z0 decided** | **7-8 days** | all of the 7 are the evidence window |

The other chains' figures are from their public documentation as I remember it; check them before
quoting them outside. Seven days is short by comparison. Do not shorten it further before the
questions on the finality safety argument (C1, C7) are answered.

### 3.4 Privacy: unbonding must not link bonds

**What a request shows:** the size `D`, the end tag, the epoch, the fee. It does not show which
bond it is. Its anonymity set is every registered bond of that size. That is better than today,
where the public term and unlock epoch narrow an exit to one cohort.

**Rules that keep it that way [proposal]:**

1. **The end tag links to nothing else.** It is a domain-separated function of the bond's stake
   secret, unrelated (for an observer) to the bond commitment, the vote nullifiers, the voting
   keys and the slash handles. Today's exit tag `H(chain, k)` has this shape and can be reused; it
   is then published at the request instead of at the exit.
2. **Requests are batched at the epoch boundary** (rule 3 of 3.2). Every request mined in an
   epoch has the same effect at the same block, so the position of a request inside the epoch
   carries no meaning. The wallet uses that: it sends each bond's request at its own random
   height in the rest of the epoch, each along the Dandelion stem, never several in one burst.
3. **Exits are batched too.** All bonds of one batch become exitable at one boundary. The wallet
   sends each exit at its own random height in the first hours after it (a default of 6 hours;
   "Withdraw now" overrides it). An exit carries its end tag, so it is linked to its own request.
   That is unavoidable and harmless: it says nothing about the creation. Each exit pays to a fresh
   one-time address and the returned notes are ordinary private notes.
4. **No visible gap.** After the request the bond simply has no attestation in epoch `E + 1`.
   Nobody can tell which bond of that size stopped.
5. **The set of sizes.** A staker who unstakes 3x10,000 + 7x1,000 + 4x100 in one epoch shows the
   same distinctive set as at creation (2.5). The batch mixes it with everyone else's requests of
   that epoch. For large or unusual stakes the wallet offers **"Unstake privately"**: it spreads
   the requests over up to 7 epochs at random and shows the last return date.
6. **Total stake.** The change of `W_elig` per epoch is public, as it is for creations. In an
   epoch with a single unstaker, the amount (not the person) is visible whatever the design.

A possible later simplification: let the request already carry the returned note and have the
ledger release it at `E + 8` by itself, so that all returns of a batch appear in one block and no
exit transaction exists. It does not fit the S2b forfeiture for voting-key offences, which needs a
proof at exit. Keep the two steps for now.

### 3.5 What the wallet shows: "funds back on <date>"

You click Unstake during epoch `E` (mainnet):

| When | What |
|---|---|
| Now | The request is proven (under a minute on a CPU) and sent at a random moment before the epoch ends. The position shows **"Funds back on <date>"**. |
| Until the epoch ends (at most 24 h) | The bond attests this epoch if it has not yet, and earns its last reward. |
| The next 7 epochs (7 days) | Unlock wait. No rewards. |
| **First block of epoch `E + 8`: 7 to 8 days after the click** | The wallet sends the exit by itself if it is open and unlocked; otherwise it shows "Withdraw". The coins arrive as an ordinary note, spendable as soon as its block is final. |

- **The date.** The wallet computes it from the block height `(E + 8) * 2,880` at 30 s per block
  and shows both: "Funds back on Tue 8 Dec, about 14:00 (block 1,234,560)". Block times vary, so
  the hour can move a little; the height is exact.
- **Before confirming**, the dialog already states the date, and that today's reward is the last.
- **Late in the epoch.** A request must be mined before the epoch ends. In the last minutes of an
  epoch (a default margin of 20 blocks) the wallet says "this request joins the next batch: funds
  back on <date + 1 day>". Once the request is on the chain the date is final.
- **Unstake privately** shows the last return date of the spread.
- **Partial unstake** works per bond. The user types an amount; the wallet picks bonds that add
  up to it, smallest sizes first, so the remaining position keeps the cheap large bonds. If the
  amount cannot be met exactly (500 Z0 from a position of 1,000 bonds), the wallet proposes the
  next amount up and says what stays staked.
- **Changing your mind.** A request cannot be cancelled. To stake again, withdraw and stake; the
  new bonds are active two epochs later.

### 3.6 Consensus changes versus wallet-only

**Consensus and relation changes [proposal].** All belong to mainnet relation v3 and stake
statement v3, which mainnet-plan phase 5 introduces anyway. The dev network keeps v2 and stays
byte-identical.

1. **Bond note and creation:** no term and no unlock epoch (`TERM_MENU_EPOCHS` and the term checks
   go away). Creation proves only the size and `activation = creation + 2`. The registry entry is
   (commitment, size, creation epoch, activation epoch).
2. **New stake kind, the unbond request.** Public: the size `D`, the end tag, the fee. Proven: a
   registered bond of size `D` is in the snapshot, the end tag belongs to it, and the **owner
   key** signed. The owner key, not the hot voting key, so that a stolen voter cannot unstake for
   you. It counts in the bond-transaction block limit (`MAX_BLOCK_BOND_TXS`), and its fee goes to
   the miner like the creation and exit fees.
3. **Ended set.** The ledger records each end tag with its request epoch in a sorted Merkle set.
   Its root at the checkpoint block of an epoch joins that epoch's attestation context. A second
   request with the same tag is refused. Reverted with its block on a reorg.
4. **Attestation and registration** prove that the bond's end tag is not in the ended set of
   their context: two short Merkle paths, an estimated 10-20% more proving work. S2b needs the
   same non-membership tool for slash handles. The check `activation <= E < unlock` becomes
   `activation <= E`.
5. **`W_elig`** by the formula of 3.2.
6. **Exit** names its end tag. The ledger checks the epoch against its own record
   (`>= E + 1 + U`) and refuses slashed tags. The exit relation no longer reads a hidden unlock
   epoch; it proves ownership, the tag, and (S2b) clean slash handles.
7. **Slashed bonds** leave `W_elig` for good at the next epoch and can neither request nor exit.
   This settles P4 open question 1: without hidden unlock epochs there is nothing to guess.
8. **Parameters:** `UNLOCK_LAG_EPOCHS = 7` keeps its value and its meaning changes from "after
   unlock" to "after the request's epoch".
9. **Node:** `getstakinginfo` and `getbonds` report the ended set and the per-epoch request
   totals; a `submitunbond` RPC; relay on the Dandelion stem like the other stake transactions;
   `state_digest` binds the ended set.
10. **stake-air:** creation without a term, attestation and registration with non-membership, a
    new request program (about the size of the exit program without its output), a simpler exit.
    New keys, so a new stake suite.
11. **Open for the cryptographer.**
    - The S2b plan lets the exit prove that none of the bond's per-period slash handles is
      slashed, "at most 360" of them. A bond without an end date has no such bound, and short key
      periods already exceed it. The design needs a bound that does not grow with the bond's age.
    - The 6-epoch tail of 3.3.
    - The end tag's unlinkability (3.4 rule 1).

**Wallet changes that follow the consensus change:** Unstake as a request, the return date, the
random release of requests and exits, "Unstake privately", automatic exit, and reward addresses.
Today the hot keystore stores the reward address of every epoch of the term (`wallet.md`,
"Staking keystore"); without a term the wallet tops them up, for example 90 epochs ahead, whenever
it is unlocked, and warns when fewer than 14 are left.

**Wallet-only, possible now on the dev's fixed terms:** show the exact unlock and exit dates
before staking; default to the 30-epoch term and move the others under "Advanced"; send the exit
automatically when it becomes possible; offer "stake again" at exit. None of this removes the
38-day minimum or the 9 idle days of re-staking. Only the consensus change does.

---

## 4. Staking reward maturity

### 4.1 How it is built today

A staking reward (claim) note enters the ledger as a **reward-origin** note
(`OriginKindClaim::Reward`, `z0-ledger/src/stake.rs`, the claim leaf). The payment relation and
bond creation refuse a reward-origin input younger than `M` blocks. There are two origin kinds,
`Ordinary` and `Reward` (`z0-relation/src/origin.rs`), and **one** `M` per proof suite, for
every reward kind: the first line `maturity <M>` of the payment suite manifest
(`payment-air/src/suite.rs`) and `StakeParams.reward_maturity_blocks` for bond creation
(`z0-stake/src/params.rs`; stake-air DESIGN section 9.0.1). On mainnet `M = 20,160`.
`StakeParams::is_valid` also requires `U * epoch <= M`, and `z0-core` asserts
`claim window * epoch <= M`. Both exist so that evidence could void a slashed bond's unmatured
rewards. That voiding was never built (staking-proposal P4, open question 3).

### 4.2 Options

| | (a) Same week as miners | (b) Short: 1 epoch (24 h) | (c) Weekly batched payout |
|---|---|---|---|
| What the user sees | A reward every day, each spendable 7 days later. First spendable reward 8-10 days after staking. | A reward every day, spendable the next day. First spendable reward 2-4 days after staking. | One payment a week. |
| Sell pressure | The long-run flow is the same in all three: at most 11,557 Z0 a day at launch. (a) holds back 7 days of rewards (about 80,900 Z0) at any time. | Holds back 1 day (about 11,600 Z0). The difference of about 69,300 Z0 is 0.44% of the year-1 supply, once. | The same flow, but all on one day of the week: a visible weekly "payday". Worse. |
| Reorg safety | More than needed. | 2,880 blocks is far beyond the bootstrap depth rule (60 blocks) and beyond checkpoint finality (2-3 blocks). A node never reorganizes below finality, so a spent reward cannot disappear. In wall-clock time it is longer than Bitcoin's coinbase maturity (100 blocks, about 17 h). | As (a). |
| Slashing clawback | Possible in theory during the week, but not built, and it would add a hook to the payment circuit. | Not possible. The penalty is the whole bond: at least 100 Z0 against a day's reward of a fraction of a percent of it. A week of rewards adds almost nothing to that deterrent. | As (a), and larger notes to void. |
| Privacy | Reward notes are public (amount and a fresh address); spending them is private. Nothing changes between (a) and (b), because a spend does not show which note or which kind it spends. | Same as (a). | **Worse.** A weekly amount depends on how many days the bond attested, so a bond that missed particular days gets a distinctive amount. It also needs a proof over the week's attestations, which links them inside the proof system. |
| Reward notes | One per bond per day. | Same. | One per bond per week (the one real advantage). |
| Compounding | Rewards can be staked again after 7 days. | After 1 day. More stake gets locked sooner. | After the weekly payout. |
| Circuit and consensus impact | **None.** | A third origin kind and a second maturity value (4.3). | A new weekly claim relation, a set of attestation records to prove against, and changes to epoch accounting (claim windows of 7 epochs). The largest change. |

### 4.3 What (b) changes [proposal]

- `OriginKindClaim` gains **`StakeReward`** (kind byte 2). The ledger records claim notes with
  it; miner, development and founder notes stay `Reward`.
- The payment relation's maturity check (payment-air P14) gets a third case: ordinary
  `h <= parent`, reward `parent + 1 - h >= M`, stake reward `parent + 1 - h >= M_s`. The thresholds
  are already public inputs of the proof, not constants in the circuit, so `M_s` is one more
  public value. The kind selector grows from two values to three, which changes the circuit and
  its verifying keys. Bond creation shares the same input program (stake-air C2), so it follows.
- Parameters: `EmissionParams.stake_reward_maturity_blocks` (main: **2,880**), a second value on
  the suite manifest line (`maturity <M> <M_s>`), and a third field in `StakeParams`.
- The two assertions of 4.1 are rewritten: the claim window must fit `M_s`
  (1 epoch <= 1 epoch holds), and `U * epoch <= M` stays for the miner value or is dropped. **This
  gives up voiding the rewards of a slashed bond, on purpose.** The project lead should confirm it.
- Cost: new verifying keys. Mainnet needs new suites for relation v3 in any case
  (mainnet-plan phase 5), so this is the moment. The dev network is untouched.
- The architecture lists a reward maturity as a mandatory gate, and `parent-chains.md` says
  "staking maturity is to be designed together with the project lead". A shorter value for stakers is
  therefore a project decision, not a deviation.

### 4.4 Recommendation

**(b), one epoch (2,880 blocks, 24 hours), for staking rewards only.** Miners keep the week.
A miner's reward is new money with nothing behind it; a staker's reward is backed by a bond that
is locked and slashable for at least 7 more days. The user-facing result is the predictability the
project lead asked for: "a reward every day; each is spendable the next day". If the circuit change is
unwelcome at v3, **(a) is the fallback and costs nothing**: it already gives a daily payout after
the first week. **(c) is not recommended**: it is the largest change, the worst for privacy, and
it concentrates selling on one day.

---

## 5. Minimum and maximum

- **Minimum stake:** the smallest denomination. 1,000 Z0 on the dev and until relation v3;
  **100 Z0 on mainnet [proposal]**.
- **Maximum per bond:** its denomination (100,000 Z0 at most).
- **Maximum per wallet or person: none.** The chain cannot enforce one: bond owners are hidden,
  and anyone could use two wallets. The wallet's bond caps (2.4) limit the *number of bonds*, for
  cost reasons, not the amount: 16 bonds of 100,000 is 1,600,000 Z0 in one action.
- **Minimum to add:** the same as the minimum stake.
- **Concentration (D14).** Weight is linear in stake, so splitting or merging gains nothing, and
  any-amount staking does not change who controls how much. It only makes it easier for small
  holders to take part, which helps. What stays true: nobody can measure how concentrated the
  stake is. The public numbers are the bond count per size and `W_elig`. So the gate for hard
  finality stays the project's judgment plus `W_elig >= 10%` of supply (finality-design O7), and the
  published policy that the treasury does not stake (D13) matters more as staking gets easier.
  The per-class bond caps (2.3) are about block space, not concentration.

---

## 6. Wallet UX spec: the Stake page

### 6.1 Layout

```
Stake                                                    [auto-attest: ON]

  Staked            Rewards earned        Today's rate          Next payout
  37,400 Z0         212.4 Z0              2.31 Z0 per 1,000     today, before 12:30
                    (198.1 spendable)     per day               spendable tomorrow

  Amount to stake   [ 37450            ] Z0     [ Max ]
                    min 100 * no maximum * available 41,200 Z0
                    -> 37,400 Z0 in 14 bonds (3 x 10,000 * 7 x 1,000 * 4 x 100)
                       50 Z0 stays in your balance
                       Earning from Wed 2 Dec * about 86 Z0 per day at today's rate
                       Lighter: [37,000 in 10 bonds] [30,000 in 3] [40,000 in 4: add 2,550]
                    [ Stake ]

  Positions
  #2  37,400 Z0   active        earned 180.2 Z0   since 2 Dec     [ Add ] [ Unstake ]
  #1   5,000 Z0   unlocking     funds back on Tue 8 Dec, about 14:00   (block 1,234,560)
  #0  10,000 Z0   ready         [ Withdraw 10,000 Z0 ]

  Rewards   date * amount * spendable from     (collapsed; the claims table)
```

### 6.2 Elements

| Element | Behaviour |
|---|---|
| **Amount field** | Any number. Hints below it: minimum, "no maximum", available balance. Live preview of the split, the liquid remainder, the first earning day and the estimated daily reward. Errors in words: "The minimum stake is 100 Z0", "You have 41,200 Z0 available". |
| **Lighter alternatives** | Shown when the split needs more than 8 bonds or when rounding saves at least half of the bonds. Each is a button that fills the amount. Above 8 bonds a line gives the daily cost on this machine (proofs a day and the proving time they take). |
| **Stake** | Asks for the passphrase once, then runs the creation queue in the background with a progress line ("Bond 5 of 14"). The queue survives a restart. A creation that misses its epoch is proven again automatically. |
| **Position** | One Stake action, a wallet-side group of bonds. Shows the staked amount, state, rewards earned and dates. Expanding it lists the bonds (size, state, missed epochs) for experts. After a restore from the 24 words the bonds are recovered (`recover-bonds`) but the grouping is not; recovered bonds are grouped by creation epoch. |
| **States** | *starting* (active from <date>), *active*, *unlocking* (funds back on <date>), *ready* (Withdraw), *forfeited*. |
| **Add** | Focuses the amount field; the new bonds join the page total as a new position. |
| **Unstake** | A dialog: amount (default: the whole position), the bonds that will be released, **"Funds back on Tue 8 Dec, about 14:00 (block 1,234,560). Today's reward is the last one for these bonds. This cannot be cancelled."**, the option "Unstake privately (spread over up to 7 days; last funds back on Tue 15 Dec)", and Confirm with the passphrase. On the dev's fixed terms the same dialog shows the term's exit date and says there is no early exit. |
| **Withdraw** | Sent automatically, at a random moment in the first hours after the return date, when the wallet is open and unlocked; otherwise a button. |
| **Rewards earned** | Total and spendable part, the rate per 1,000 Z0 per day (exact for the current epoch: `B` and `W_elig` are public), and the missed days if any. |
| **Next payout** | The current epoch's attestation window as a time range, or "paid today at 09:41" once it is on the chain, plus "spendable <date>" (the maturity). If the daemon is off: "Auto-attest is off: no rewards are being earned". |
| **Kept from today** | The auto-attest switch with the one-machine warning, "Offline is never punished", "Three ways to stake", and the dev banner on dev networks only (`wallet.md`, F10). |

### 6.3 CLI equivalents [proposal]

```
z0-wallet stake --amount 37450 [--max-bonds 16] [--round exact|down|up] [--dry-run]
z0-wallet stake --amount 5000                       # adding is the same command
z0-wallet staking                                   # staked, positions, rewards, next payout
z0-wallet unstake --amount 5000 | --position 2 | --all  [--spread-days 7] [--dry-run]
z0-wallet withdraw                                  # complete every exit that is ready
```

`--dry-run` prints the split, the remainder, the daily cost and the dates without sending
anything. The existing commands stay for experts and scripts: `stake --denomination ... --term ...`
(the term only on the dev's fixed terms), `bonds`, `unstake --bond N`, `recover-bonds`,
`staking-daemon`.

### 6.4 Background jobs of the wallet

- **Creation queue** (2.6) and **exit when ready** (3.2).
- **Reward sweep.** When more than a set number of spendable reward notes exist, merge them 4 at
  a time into one note, at random times. Without it a 14-bond stake leaves about 5,100 small
  notes a year.
- **Optional auto-compound.** When the swept rewards reach a denomination, propose (or, if
  enabled, create) a new bond.

---

## 7. Implementation plan

### 7.1 Wallet-only: can be done now, no consensus change

Works on the dev network with today's sizes (minimum 1,000 Z0) and fixed terms.

| Step | Where |
|---|---|
| Split planner: amount -> bonds, cap, remainder, alternatives; a pure function | `z0-wallet/src/stake.rs` |
| Cost preview from the node's suite and key period (proofs per day, time on this machine) | `z0-wallet/src/stake.rs`, `stake_prover.rs` |
| Creation queue: exact-note self-payment -> wait for finality -> create; persisted, resumable, re-proves after a missed epoch | `z0-wallet/src/stake.rs`, wallet payload |
| Positions: grouping in the encrypted wallet payload; combined view; grouping by creation epoch after a restore | `z0-wallet/src/stake.rs` |
| Exact dates for activation, unlock and exit; exit sent automatically when ready | `z0-wallet/src/stake.rs`, `stake_daemon.rs` |
| Default term 30 epochs, others under "Advanced" | GUI, CLI |
| Reward sweep | `z0-wallet/src/send.rs`, `stake_daemon.rs` |
| CLI: `stake --amount`, `staking`, `unstake --amount / --position / --all`, `withdraw`, `--dry-run` | `z0-wallet/src/bin/z0-wallet.rs` |
| Stake page per section 6 | `z0-wallet-gui/ui/pages/stake.slint`, model, worker |

### 7.2 Consensus and relation changes: mainnet relation v3 / stake statement v3

None of these may touch the dev network. They go into the main and test profiles with
the v3 suites.

| Change | Where |
|---|---|
| Denomination 100 Z0; optional per-class bond caps | `z0-stake/src/params.rs` (`DENOMINATION_COINS`), `z0-ledger/src/stake.rs` (registry count), stake-air creation |
| Bond creation with a change output | `z0-stake` bond relation, stake-air creation programs, `z0-ledger/src/stake.rs` (one more leaf) |
| **Open-ended bonds (decision):** no term or unlock in the bond; the unbond request kind; the ended set and its root in the attestation context; non-membership in attestation and registration; exit against the public record; the `W_elig` formula; the slashed-weight rule (section 3.6) | `z0-stake` (`params.rs`, `bond.rs`, `attest.rs`), `z0-ledger/src/stake.rs` and `finality.rs`, stake-air (attestation, creation, exit, a new request program), node RPC (`getstakinginfo`, `getbonds`), `state_digest` |
| Staking reward maturity: origin kind `StakeReward`, `M_s` | `z0-relation/src/origin.rs`, `z0-core/src/params.rs` (`EmissionParams`), `z0-stake/src/params.rs` (`StakeParams`), payment-air (maturity check, manifest line), stake-air creation input, `z0-ledger/src/stake.rs` (claim leaf kind), wallet maturity display |
| Wallet follow-up: Unstake as a request, "funds back on <date>", random release of requests and exits, "Unstake privately", reward-address top-up, 1-day maturity display | `z0-wallet`, `z0-wallet-gui` |

Order: 7.1 first (independent). The 7.2 items are designed together with stake statement v3
(S2b) so that the stake circuits are re-keyed once.

### 7.3 Tests

- **Planner (unit and property):** the split never exceeds the amount; the remainder is below the
  smallest size unless the cap cut it; the bond count is minimal; the cap holds; 37,450 gives
  3 / 7 / 4 and 50; below the minimum is refused; alternatives are correct.
- **Queue (node e2e, fake PoW):** a 14-bond stake completes; a kill in the middle resumes without
  a double spend or a duplicate bond; an epoch rollover mid-queue re-proves; insufficient balance
  stops cleanly with the bonds already made intact.
- **Positions:** totals equal the sum of the bonds; restore regroups; partial unstake picks the
  stated bonds.
- **Dates:** the shown exit height equals the first height at which the ledger accepts the exit
  (one block earlier is refused), for both fixed terms and open-ended bonds.
- **Open-ended bonds (ledger):** a bond attests for 400 epochs without any transaction; a
  request in `E` leaves the attestation of `E` valid (before and after the request); the
  attestation and a new registration in `E + 1` are refused; `W_elig` drops at `E + 1`; a key
  registered in `E` for a period of `E + 1` still votes and can still be slashed; the exit is
  refused in the last block of `E + 7` and accepted in the first block of `E + 8`; a request
  proven for another epoch is refused; a second request is refused; a request before activation
  works; evidence during the unlock wait forfeits the bond; a slashed bond can neither request
  nor exit; a reorg reverts requests and the ended set; journal replay.
- **Unbonding privacy (wallet):** requests and exits of one position go out at distinct random
  heights inside their windows, never two in one submission; the late-epoch margin moves a
  request to the next batch and the shown date with it.
- **Relation v3 (differential, as for v2):** every new AIR against the native checker; the
  mutation sweep; non-membership soundness (an ended bond cannot attest or register).
- **Maturity kinds:** a stake reward is refused at age `M_s - 1` and accepted at `M_s`; a miner
  reward is refused at `M - 1` and accepted at `M`; claiming the wrong kind is refused; a proof
  made under one parameter set is refused under another.
- **Class cap:** the creation that would exceed the cap is refused; a request frees a slot at the
  stated epoch.
- **GUI:** view-model tests for every state, the preview and the Unstake dialog; screenshots of
  the Stake page states.

---

## 8. Open questions, each with a recommended answer

| # | Question | Recommended answer |
|---|---|---|
| Q1 | Any-amount staking by auto-split in the wallet, shown as one figure? | **Yes.** Build the wallet-only part now (7.1). |
| Q2 | Add a 100 Z0 denomination on mainnet? | **Yes**, as the minimum stake, together with a per-class bond cap. Confirm once the compressed registration proof size is measured. |
| Q3 | Add a 10 Z0 denomination? | **No.** Same network cost as a 100,000 bond, almost no reward. |
| Q4 | Bond cap in the wallet? | **16 per Stake action**, cost shown above 8, a warning above 32 active bonds per wallet. |
| Q5 | Fixed terms? | **Decided 2026-11-30: none.** Open-ended bonds, unbond at any time, 7-epoch unlock wait (section 3), built in stake statement v3. |
| Q6 | When does a request take effect? | **At the next epoch boundary**, for every request of that epoch together. The bond earns its last reward in the request's epoch. Funds back 7 to 8 days after the click. |
| Q7 | Voting keys registered a day ahead can sign for one more epoch, which leaves 6 epochs of evidence time for them instead of 7. Accept, or open the exit one epoch later (8 to 9 days)? | **Accept 6 for that tail**, subject to the cryptographer's review. |
| Q8 | Can a request be cancelled? | **No.** It keeps the rules and the public weight simple. Stake again after the withdrawal. |
| Q9 | Staking reward maturity: a week, a day, or weekly batches? | **One epoch (24 h) for staking rewards; miners keep the week.** Fallback: the same week, with no change. No weekly batches. |
| Q10 | With a 1-day maturity, the rewards of a slashed bond can no longer be voided (never built). Accept? | **Yes.** Forfeiting the whole bond is the penalty. |
| Q11 | A maximum stake? | **None.** It cannot be enforced privately; the wallet limits the number of bonds only. |
| Q12 | Bond creation with a change output in relation v3? Several bonds in one proof? | **Change output: yes.** Several bonds in one proof: ask the cryptographer, because it publishes the set of sizes as one transaction. |
| Q13 | Key period on mainnet in blocks. The documents say "60 blocks (1 hour)" and "360 blocks (6 hours)", written for 60 s blocks. At 30 s these are 30 minutes and 3 hours; the main profile has 360. | **State it in wall-clock time: 120 blocks for one hour, 720 for six.** The cost tables here assume 24 registrations a day. |
| Q14 | On the dev's fixed terms, until relation v3: default term? | **30 epochs**, the others under "Advanced", with the exact exit date shown before staking. |
| Q15 | "Unstake privately" (spread over up to 7 epochs) on by default? | **Off by default, offered in the dialog**, and suggested by the wallet for positions of more than 8 bonds. |

## Status as built (2026-12-03)

Decisions: open-ended bonds (section 3) and any-amount staking (section 2), on chains with
note version 3 (stake statement v3 rides with note version 3: `StakeParams::open_bonds()`).

| Part | Built |
|---|---|
| Bond | term 0, unlock `u64::MAX` (`OPEN_UNLOCK_EPOCH`); v3 menu `DENOMINATIONS_V3` = 100, 1,000, 10,000, 100,000 Z0. A v3 chain creates open-ended bonds only, a v2 chain fixed-term bonds only (`z0-stake`, ledger, stake-air). |
| Unbond request | stake kind 8, `UnbondStatement` (anchor, end tag, D, request epoch E, leave epoch `max(E+1, activation)`), signed by the owner key (the hot voting key cannot unstake), no fee. Proven by the new stake-air program `unbond`. RPC `submitunbond`, `getunbond`, `getunbonds`, `getendedset`. |
| Ended set | sorted end tags of requested bonds, Merkle root (depth 32) in the attestation context of each epoch. A v3 attestation or registration names `ended_root` and proves non-membership (the attestation program's v3 variant). The attestation of E stays valid after a request in E. |
| Exit | from `E + 1 + U` = E + 8 (one block earlier: `ExitTooEarly`), checked by the ledger against the public request record; the relations do not bound the exit epoch on a v3 chain. |
| `W_elig` | a requested bond leaves the eligible weight at its leave epoch; slashing during the unlock wait still applies. State digest v6 binds the requests and the ended set. |
| Wallet | `z0-wallet stake --amount X` splits X into denominations (largest first, at most 16 bonds, alternatives shown, `--dry-run`); a queue survives a restart. `unstake --bond/--all/--amount` sends requests on v3 chains (whole bonds, smallest first); `withdraw` exits those whose wait is over. Claim keys of open bonds are derived 400 epochs ahead and topped up. |
| Daemon | skips ended bonds, builds the ended witness from `getendedset` (root checked), restore barrier from the node's height; a bond proof that lands in the next epoch is rebuilt. |

Not built: an unbond fee, randomised release of requests ("unstake privately", section 3.4), and
the private-weight changes of section 4.

## 8. Voting: the one penalty, and why an honest wallet cannot run into it

A bond votes on checkpoints: every 5 blocks the stakers sign which block they saw. When two
thirds of the bonded stake signed the same block, and then the block 5 later, the first one is
final. On main this makes a payment final 6 to 10 blocks after it was mined (3 to 5 minutes at
30-second blocks).

There is one thing a staker can be punished for: signing two different votes for the same
checkpoint (a double vote). Nothing else is punished. Being offline, voting late, missing a
whole day, restarting the wallet: none of it costs anything except the votes not cast in that
time.

What a proven double vote costs today: anyone who sees the two signatures can put them in a
block (the proof is the two signed votes, nothing else). From that block on the voting key is
out: it cannot vote for the rest of its period and its weight no longer counts. No coins are
taken at launch. Loss of the whole bond is built behind `bond_forfeit` and stays off until
reviewed, because it links a bond's registrations and an honest mistake must not cost a bond;
read "a double vote ejects the key" where this section says penalty.

The wallet makes an accidental double vote impossible:

- Before it signs a vote it writes the vote to a journal file on disk and waits until the disk
  has it. Only then does it sign. After a crash, a power cut or a restart the journal is still
  there.
- It refuses to sign any vote that conflicts with one in the journal: a second vote for the same
  checkpoint, or a vote that wraps around an earlier one. Signing the very same vote again is
  fine and harmless.
- The journal is locked while a voter runs. Two voters cannot use one journal.
- Each installation has its own voting key. The key is made from the bond, the key period and a
  random id that is created with the journal. The chain takes one voting key per bond and key
  period (3 hours on main).
- Restoring a wallet from the seed phrase or from a backup creates a new journal with a new id,
  so the restored wallet has different voting keys. The key that is registered on the chain for
  the running period belongs to the old installation, and the restored wallet cannot sign with
  it. On top of that the wallet sets a restore barrier when it finds its journal missing or
  damaged: it signs nothing in the staking epoch in which it was restored. In plain words: a
  restored wallet sits out the rest of the running epoch (at most one day on main, which is
  more than a full key period), then registers its own keys and votes again. It cannot
  double-vote against its former self.
- The same rule covers two machines set up from the same bond: only the one whose key got
  registered votes; the other shows "registered elsewhere".

- An old copy of the vote journal (`<wallet>.votes`) put back from a file backup has the same
  keys but not the latest votes. The wallet checks for this before every vote: it asks the node
  which votes the chain has already counted for its key. If the chain shows a vote the journal
  does not hold, the journal is behind, and the wallet does not vote with that key for the rest
  of the key period. From the next period on it votes with a fresh key.

What is left: a vote that was signed but not yet in a block when the old copy was put back
(a window of about one block), and the same journal file running on two machines at the same
moment. Do not copy the files `<wallet>.votes` and `<wallet>.stakesign` between machines and do
not roll them back; a backup of the seed phrase is enough and is safe.

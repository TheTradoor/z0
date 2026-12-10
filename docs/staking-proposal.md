# Staking design proposal

Status: design record. This document was written as a proposal before staking was built, and
its status sections were added as the parts were implemented. The rules in force on the main
profile differ from the proposal in these points: bonds are open-ended with denominations of
100, 1,000, 10,000 and 100,000 Z0 (`staking-ux.md`), the epoch is 2,880 blocks and the reward
maturity 20,160 blocks, and stake transactions carry `sa2-pqzk` proofs. Penalties as
implemented: two attestations for one epoch duty with different checkpoints forfeit the bond.
Two conflicting checkpoint votes of one session key eject that key for the rest of its key
period and do not forfeit the bond. The slashing mechanics discussed in section 6.2 beyond
that are not implemented. Everything marked **[proposal]** is a suggestion, not an
architecture requirement. Requirements are cited with file
and line. Estimates are marked as estimates.

Sources read: `crates/z0-relation/src/{stake.rs,note.rs,error.rs,transport.rs}`,
`crates/z0-core/src/{accounting.rs,emission.rs,reward_height.rs}`,
`crates/z0-ledger/src/{issuance.rs,lib.rs}`, `docs/{issuance,payments,wallet,parent-chains}.md`,
two unpublished architecture appendices (v114: **APX-A**, the cash program construction, and
**APX-F**, the field construction), and the cryptographer brief.

---

## 0. Decisions (with a recommendation)

| # | Decision | Recommendation |
|---|---|---|
| D1 | What staking does | **Duty-based:** stakers attest one checkpoint per epoch. These attestations become the confidential checkpoints. Roll it out in two stages: S1 pays for attestations, but they do not finalize anything; in S2, a 2/3 certificate finalizes. Governance and fast locks reuse the same machinery later. |
| D2 | Reward formula | Per epoch, pro rata over the **eligible** weight, not the attesting weight: `reward = floor(D * B / W_elig)`. The share of anyone who does not attest is never issued. |
| D3 | Epoch length | **1440 blocks (24 h at 60 s).** It fits desktop proving cost and proof sizes. |
| D4 | Bond shape | **Fixed-term bonds** with public denomination and public activation/unlock epochs. Terms come from a small menu (30 / 90 / 180 / 360 epochs). There is no early exit. |
| D5 | Timing | Activation delay: **1 epoch** on main and test, 2 on the dev (1440-block epochs). Evidence/unlock lag U: **7 epochs (= 10080 blocks)**. Minimum term: **30 epochs**. |
| D6 | Minimum stake | Fixed denominations **1,000 / 10,000 / 100,000 Z0**. There is **one bond per attestation proof**. |
| D7 | Claim maturity | Claim notes are reward-class notes with the existing **10080-block** maturity. Unlocked principal gets no extra maturity. |
| D8 | Slashing | **Equivocation only.** The whole bond is forfeited: it can never exit, and burns never restore issuance capacity. There is no downtime slashing; missing an epoch only forfeits that epoch's reward. |
| D9 | Accounting change | Accept an **epoch-level staking budget** in `z0-core`: claims for epoch e are capped at that epoch's summed 30% budget. Unclaimed budget is never issued. |
| D10 | Delegation / pools | **None in v1.** |
| D11 | What is public | Total bonded stake, per-epoch eligible and attesting weight, each bond's denomination and term at creation, and each claim's amount. **Not public:** who owns a bond, which bond attested, or where its reward went. |
| D12 | Proof programs | **Two new guests with their own pins:** `bond` (create/exit) and `stake` (attest+claim). The **payment pin stays unchanged.** |
| D13 | Treasury coins | As a policy, the SOAP treasury does not stake. It cannot be enforced privately, so it must be a published commitment. |
| D14 | Go-live gate for S2 finality | S2 is enabled only by a later upgrade, after S1 has run and production proofs are much smaller. This is your judgment call, because stake concentration cannot be measured privately. |

---

## 1. What is already fixed

### 1a. Already built (dev code, not consensus)

- **Bonds are notes.** `NotePolicy::Bond(BondPolicy { voting_key_binding, activation_epoch,
  maturity_epoch, unlock_epoch })` is committed inside the note (`note.rs:61-96`, encoded at
  `note.rs:350-355`). The ordering is `activation <= maturity < unlock`, and the unlock epoch is
  exclusive (`note.rs:63`, `note.rs:80`). The voting key must differ from the owner key
  (`note.rs:429`, `stake.rs:179` `RestrictedKeyNotDistinct`).
- **Key separation already exists.** The comment on `BondWitness` says "No owner signing key or
  owner signature is required for voting". The voting key alone signs a stake statement
  (`stake.rs`, test `restricted_key_alone_authorizes_registered_snapshot_weight`).
- **Vote nullifiers.** There is "one canonical nullifier per existing bond, epoch and
  authenticated duty" (`note.rs:374`), derived from the nullifier secret, commitment, epoch and
  `duty_id`. The decision does not enter it (test
  `decision_is_signed_but_cannot_change_the_vote_nullifier`). So two conflicting votes from the
  same bond in the same epoch/duty share a nullifier. That is exactly the property equivocation
  detection needs.
- **Eligibility checker.** `check_stake_eligibility` (`stake.rs:106-207`) checks the following:
  - the bond is in the snapshot root;
  - the bond is activated and mature at `snapshot_epoch`;
  - it stays locked past `required_lock_through_epoch` (`stake.rs:160`);
  - it is unspent;
  - the vote nullifier is unused;
  - the voting key signature (ML-DSA, `verify_authorization`) is valid over a statement that
    binds chain, version, tag, snapshot, epoch, `duty_id`, `decision_digest` and lock epoch;
  - linear weight is computed with checked sums, for up to `MAX_STAKE_BONDS = 8` bonds.
- **It is only a native checker.** No proof program runs it. The pinned payment program
  **refuses bond openings**: a bond opening is 514 bytes, and the transport only accepts the
  410-byte RecipientV2 payment form (`transport.rs:16-19`). Bond exit is refused with "bond exit
  is outside the payment checker" (`error.rs:71`). So bonds can be neither created nor spent on
  the dev network today.
- **Accounting is ready for "earned only".** `SupplyState::issue_block(height, earned_staking)`
  refuses `earned > staking_budget` and records `unearned = budget - earned`, which is never
  issued (`accounting.rs:88-117`). The caller "must prove staking eligibility and duty evidence"
  (`accounting.rs:91`).
- **Ledger hook.** `RewardRole::Staking = 2` already exists in the reward opening format
  (`issuance.rs:39-43`). `SplitIssuance` refuses it today (`issuance.rs:18-19`). The wallet
  scanner already accounts for a `staking` role (`wallet.md:43`, `wallet.md:361-362`).
- **Finality hook.** `Ledger::finalize(height)` exists. "Who may call it (checkpoint certificates)
  is NOT defined here and remains an open gate" (`z0-ledger/src/lib.rs:36-37`). The current depth
  rule is "a placeholder for the architecture's confidential checkpoints, not a finality design"
  (`payments.md:101`).

### 1b. Required by the original architecture (cited)

- **Confidential checkpoints, bootstrap, quorum and anti-equivocation are base gates**, not later
  features: "confidential checkpoints and REAL initial bootstrap/quorum/durable
  anti-equivocation" (APX-A:63). Base "quorum, anti-equivocation, 10080-block maturity" gates
  "remain mandatory" (APX-A:406).
- **The open checkpoint items are explicitly bond- and epoch-shaped:**
  "initialcheckpointfinality/normalconservedconsumedbonds/fullquorumdenominator/epochs-rounds/
  durableantiequivocation" (APX-F:2312). I read this as follows:
  - bonds are normal conserved notes that get consumed;
  - the quorum is measured against the **full** eligible denominator;
  - there are epochs/rounds;
  - anti-equivocation is durable.
- **Constraints on how to build them:** "No selftrust/premine/adminmint/elapsedtime/
  transparentfallback/newVRF/aggregatekey/weakersecurity" (APX-F:2312). This rules out a new VRF,
  an aggregate signature key, elapsed-time rules and a transparent fallback.
- **Bond principal is its own policy:** "Bond principal/unlock and pool/developer issuance
  classification/spending/maturity remain their own unselected or authenticated policies, never
  default exemptions"; "Immature rights cannot be laundered" (APX-F:1986).
- **The kernel has no checkpoint value yet:** "Confidential checkpoint eligibility and bootstrap:
  undefined in source ... UndefinedGate::CheckpointEligibilityAndFinalityUnresolved"; staking
  principal is "not classifiable from OriginKindClaim" (cryptographer brief, relation map).
- **Later roadmap that must not be blocked:** "governance/fastlocks/migration-history-capacity/
  Aegis" are "reviewed version/hardfork milestones" (APX-F:2312).
- **Staking references:** the reference catalog lists external staking designs (APX-F:2280), but
  says not to import archived economics as requirements (same line).
- **Earlier statements:**
  - 30% of issuance goes to stakers, "issued only when earned" (`issuance.md`);
  - "Qt-wallet stakers who run a node" (`parent-chains.md:21`);
  - "Staking maturity is to be designed together with the project lead" (`parent-chains.md:20`);
  - fast locks come later (`wallet.md:575`).

### 1c. Open (this proposal fills it in)

- What the duty is.
- Epoch length.
- The reward formula and claim path.
- Which bond fields are public.
- How bonds are created and exited (no program exists).
- Slashing.
- Quorum threshold and bootstrap.
- How checkpoints change fork choice.
- Wallet and node flows.

**Not found anywhere:** "Aegis" is only a roadmap name in the appendix; I found no definition. I
make no assumption about it beyond keeping `duty_id` domain separation open.

---

## 2. What staking does in z0

| Option | Fits "earned"? | Fits architecture? | Notes |
|---|---|---|---|
| Pure reward for locking (savings) | Weak: locking is the only "work" | Leaves the checkpoint gate unfilled | Simplest. Pays 30% of issuance for nothing the chain needs. |
| **Duty: attest checkpoints** | Yes: one attestation per epoch is the evidence | Fills "confidential checkpoints / quorum / anti-equivocation" (APX-A:63, APX-F:2312) and uses the existing `duty_id` and `decision_digest` | Recommended. |
| Governance votes | Votes are rare, so they cannot justify a per-epoch reward | Governance is a later milestone (APX-F:2312) | Reuse later via a separate `duty_id`. |
| Fast-lock collateral | Not until fast locks exist | A later milestone | Must not be precluded (see section 2.3). |

**Recommendation (D1) [proposal]:** stakers' duty is to sign, once per epoch, an attestation of
the chain's checkpoint for that epoch. Attestations are proofs over the stake relation, so they
reveal no identity. Attesting is the duty evidence that `issue_block` requires.

Roll it out in two stages:
- **S1 (attest only):** attestations are counted and paid, but finality stays on the depth rule.
  This builds the bond set, tooling and real participation data with no new safety risk.
- **S2 (finality):** a checkpoint becomes final once attestations reaching >= 2/3 of `W_elig` are
  included on the chain (see section 6.1).

### 2.1 Checkpoint target [proposal]

- Epoch `e` covers heights `[e*L, (e+1)*L)`.
- Checkpoint `C_e` is the block at height `e*L` on the attester's chain.
- `decision_digest = H("z0.checkpoint.v1", chain_id, e, block_id(e*L), C_{e-1}_id)`.
- Attestations for `C_e` are valid only in blocks of a chain that contains `block_id(e*L)`. They
  are accepted from height `e*L + 60` (depth-final, so honest nodes agree on the target) to
  `(e+1)*L - 1`.
- Because the target is deterministic, there is no proposer, no lottery and no randomness to
  grind.

### 2.2 Accounting fit (D9)

The current API is per block: `earned_staking <= staking_budget(h)` (`accounting.rs:106`). Private
stakers cannot be paid inside the coinbase, because nobody knows who they are. They must claim.
Claims for a whole epoch arrive spread over the next epoch's blocks, and any single block's claims
can exceed that block's 4.8 Z0 budget. So the per-block invariant has to be lifted to the epoch
level:

1. Every block still computes its 60/30/10 split exactly as today, and its coinbase still issues
   `earned_staking = 0`. The block's `staking_budget(h)` is added to a per-epoch, per-branch
   counter: `B_e = Sum_{h in e} staking_budget(h)`. This is a deterministic accounting value, not a
   pool: nothing is issued and no note exists.
2. Attestation transactions for checkpoint `C_{e+1}` mint claim notes paid from `B_e` (the
   completed previous epoch, so `B` is known when proving). The ledger enforces
   `Sum claims(e) <= B_e`, and the floors guarantee it.
3. When the attestation window closes, `B_e - Sum claims(e)` is **never issued**. This is exactly
   today's "unearned staking is never issued" rule, applied over an epoch instead of a block.
4. Claims add to cumulative issuance in the block that includes them. The existing refusal of
   blocks above `ISSUANCE_CAP` still applies.
   - Edge case: near the cap (about 84M blocks out, `issuance.md`), later blocks' clipped budgets
     do not know about pending claims. A late claim that would cross the cap is refused, and that
     reward is simply never issued.
   - This is safe, and you should accept it knowingly.

This keeps "no protocol pool" in substance: there is no balance, no account, and no redirection.
One question is for you to confirm: is an epoch counter of *unissued, claimable* budget compatible
with your "no protocol pool" decision? I believe it is, but it is your call.

### 2.3 Not precluding governance and fast locks [proposal]

- Every use is a different `duty_id`, for example `"checkpoint"`, `"gov:<proposal>"` or
  `"lock:<epoch>"`. Vote nullifiers are already per `(bond, epoch, duty)`, so the uses never
  collide.
- An attestation proof takes about 20 minutes, so it cannot back a fast lock that needs seconds.
  To keep fast locks possible, each epoch attestation **also registers a per-epoch session key**:
  - a fresh ML-DSA public key, bound into the statement;
  - later fast-lock signatures are plain ML-DSA signatures by that key, which need no new proof;
  - double-locking is equivocation by the session key and is slashable through the same evidence
    path (section 4, D8);
  - this is an ordinary signature per lock, not an aggregate key, so it respects APX-F:2312.
- Bonds stay usable as collateral because they are locked for U epochs after their last
  attestation (`required_lock_through_epoch`).

---

## 3. Reward mechanics

### 3.1 Formula and the private-weight problem (D2, D6, D11)

- `W_elig(e)` is the total weight of bonds that are eligible at the snapshot for epoch e. It is
  the "full quorum denominator" (APX-F:2312).
- For a bond of denomination `D` that attests `C_{e+1}`, the reward is
  `r = floor(D * B_e / W_elig(e+1))`.
- The share of non-attesting weight is unearned and is never issued.

Why use the eligible denominator rather than the attesting weight:
- The amount can be computed **at proving time**. Later attesters never dilute earlier claims,
  so no deferred second pass is needed.
- Not attesting directly costs the staker, which is the incentive the duty needs.

The private-weight problem: a quorum needs a public sum of weight, and a pro-rata reward needs the
weight inside the proof. A fully hidden weight cannot be summed publicly by many independent
provers without a new aggregation primitive, and the architecture excludes "newVRF/aggregatekey"
(APX-F:2312). The dev relation also already makes `StakeClaim.weight` **public** (`stake.rs:31`).

My proposal is to make weight public but non-identifying:
- **Fixed denominations** (1k / 10k / 100k Z0).
- **One bond per attestation proof** (`MAX_STAKE_BONDS = 1` in the production statement). A
  statement that sums several bonds would publish the staker's total, and that multiset of bonds
  would fingerprint the staker across epochs.
- Each attestation therefore reveals only "one bond of denomination D, from the eligible set".
  The anonymity set is every eligible bond of that denomination.
- Consequence: a staker with n bonds proves n times per epoch. Larger denominations keep n small.

For `W_elig` to be computable publicly, bond creation must publish denomination, activation epoch
and unlock epoch. Today these sit hidden inside the commitment.
- Exits happen only after unlock, when the bond has already stopped counting. So `W_elig(e)` is a
  pure function of public creation records.
- Slashed bonds still count in the denominator; their share is just never issued.
- The term menu and epoch-aligned activation keep the public cohort small: (denomination, term,
  activation epoch). Bonds created in the same epoch with the same choices are indistinguishable.

### 3.2 Claim notes

- The attestation transaction carries one `RewardRole::Staking` opening with amount `r`, paid to a
  **fresh one-time capability**. This reuses the existing public-opening reward path
  (`issuance.rs`), which already exists for miners.
- The proof binds the opening digest into the statement (through `decision_digest` or a new
  field), so the opening cannot be swapped.
- Amount `r` is public, but it is derivable from D anyway.
- Recipient: one fresh capability per claim, as `issuance.md` already advises for miners. Because
  the opening has no nullifier or spending secret, the later spend stays unlinkable.
- The claim is minted in the same transaction as the attestation. No second proof and no claim
  nullifier are needed: the vote nullifier for `(bond, e+1, "checkpoint")` prevents a double
  claim.
- Rewards are paid for a valid, timely attestation on the canonical chain whether or not the
  quorum is reached. If the quorum were required, payment would have to be deferred.

### 3.3 Statement v2 changes [proposal]

| Field | Today (`stake.rs`) | Proposal |
|---|---|---|
| `voting_key_binding` | Public per claim (`stake.rs:30`) | **Private.** Public it links every epoch's attestations of a bond, which is the largest leak in the dev relation. |
| `weight` | Public per bond | Public, but only as a denomination. |
| bonds per statement | 1..=8 | Exactly 1. |
| session key | Absent | Fresh ML-DSA pk (section 2.3). |
| claim opening digest | Absent | Bound. |
| equivocation tag | Absent | `t = a + c*k` style tag (section 6.2). |
| bond spentness | Checked against a caller set | Replaced: bonds cannot exit before unlock, and slashed bonds are blacklisted by tag (section 6.2). |

### 3.4 What is public

- **Public:** bond creations (denomination, term, activation and unlock epochs, but not the
  owner); `W_elig(e)` and therefore total stake; per-epoch attesting weight and count; each
  attestation's vote nullifier, denomination, session key and claim opening; equivocation
  evidence; and the exit amount.
- **Private:** which creation an attestation belongs to; the voting key; the owner; and the links
  between epochs. Exception: a bond that is alone in its cohort is unlinkable only among bonds of
  the same denomination. Cohorts help at exit, not at attestation.

---

## 4. Maturity and timing (decision)

Fixed inputs:
- 60 s blocks;
- reward maturity 10080 blocks (`reward_height.rs:13`);
- proving takes about 20-27 min on the 20-core dev machine and about 52 min on 2 vCPU for a 1x1
  payment (`payments.md:179`, `wallet.md:346`, `results/proof-1x1`: 3,143 s on 2 vCPU);
- proofs are 61-85 MB.

| Parameter | **A. Daily (recommended)** | B. Responsive | C. Minimal / savings-first |
|---|---|---|---|
| Epoch length L | 1440 blocks (24 h) | 360 blocks (6 h) | 10080 blocks (7 d) |
| Duty | Checkpoint attestation, S1 then S2 | Same | Weekly liveness attestation only; never finality |
| Activation delay | 2 epochs (bond counts from snapshot e >= creation + 2) | 4 epochs (1 d) | 1 epoch |
| Term menu (minimum bond period) | 30 / 90 / 180 / 360 epochs | 28 / 112 / 364 epochs | 4 / 13 / 52 epochs |
| Unlock lag U (`required_lock_through_epoch = e + U`) | 7 epochs = 10080 blocks | 28 epochs = 10080 blocks | 1 epoch |
| Claim maturity | 10080 blocks (reward class) | 10080 | 10080 |
| Minimum stake / denominations | 1k / 10k / 100k Z0 | 100 / 1k / 10k Z0 | 1k / 10k / 100k Z0 |
| Slashing | Equivocation -> whole bond forfeited | Same | None (no finality duty, so nothing to equivocate) |
| Proofs per bond per day | 1 | 4 | 1/7 |
| Data per 100 bonds per day (dev proofs) | ~6-8.5 GB | ~24-34 GB | ~0.9-1.2 GB |
| Finality latency (S2) | ~1-2 days | ~6-12 h | n/a |

Trade-offs:
- **A** suits the desktop staker best: the node must be online for part of every day, not all the
  time. The cost is that checkpoint finality is daily, so short-term anchor finality has to stay
  on the depth rule (section 6.1).
- **B** finalizes faster, but asks for four proofs a day per bond (1-4 h of a desktop CPU) and four
  times the bandwidth. With dev proof sizes this is not viable beyond a handful of stakers.
- **C** is cheap, but it pays 30% of issuance for almost nothing and does not fill the checkpoint
  gate (APX-A:63). It is only defensible as a stopgap.

Recommendation: **A.** Notes on option A:
- U = 10080 blocks makes the equivocation evidence window equal to the reward maturity week. Claim
  notes from a slashed bond have therefore not matured when evidence can still land. I propose
  that evidence also voids them: their openings are public and their slash tags are bound, so they
  can be refused at spend.
- The bond itself is not a reward note. After unlock, its principal returns as an ordinary note
  with no new maturity (APX-F:1986 requires an explicit policy; this is that policy). The
  principal was mature when it was bonded: the bond creation proof requires mature inputs, the
  same as payments.
- Option A's term menu means a bond attests for about `T - U - 2` epochs. For example, a 30-epoch
  term attests for about 21 days.

---

## 5. Node and wallet requirements

### 5.1 Wallet (the existing Stake / Claim screen, `wallet.md:499-500`)

- **Stake.**
  - The user picks a denomination (or several bonds) and a term. The wallet shows the activation
    epoch and the unlock date.
  - It creates a separate voting ML-DSA keypair per bond. This must differ from the owner key,
    which is already enforced (`note.rs:429`).
  - It builds the bond creation transaction. This is a `bond`-guest proof costing about the same
    as a payment, roughly 20-30 min.
- **Claim (automatic).**
  - There is no separate claim action: each epoch's attestation mints the claim.
  - The screen shows attested and missed epochs, earned Z0, and immature or mature claims
    (`staking` role, 10080 blocks).
  - A "missed epoch" warning appears if the node was offline for the whole window.
- **Unstake.**
  - There is no early exit; the screen shows a countdown to the unlock epoch.
  - After unlock, an exit proof (`bond` guest) returns the principal to a fresh ordinary note.
  - A slashed bond shows as forfeited.
- **Key handling.**
  - The owner signing key is needed only for bond creation and exit, so it can stay cold.
  - The staking daemon needs the **voting key and the bond's nullifier secret**. These are hot: they
    can sign and deanonymize this bond, but they cannot spend it.
  - The idle auto-lock (`wallet.md:461`) wipes the data key after 15 min, so the staking keys need
    their own encrypted store that stays unlocked while staking is enabled.
  - The wallet must keep a durable **anti-double-sign record** (epoch, duty -> decision) and
    refuse to sign a second decision. This is what protects honest users from equivocation, for
    example after a restore from backup.

### 5.2 Node

- **Availability.** Under option A, the node must be online and synced at least once within each
  ~23-hour (1380-block) attestation window, plus the proving time. "Always-on" is recommended but not
  required.
- **Attestation scheduling.**
  - Prove after `e*L + 60`, and submit at a **randomized** time within the window.
  - Submit through a relay path that does not tie the node's IP to the same bonds every day.
    Without this, timing and IP link a bond's epochs even with perfect proofs.
- **New RPC and relay.** `getstakeinfo` (epoch, `B_e`, `W_elig`, cohorts), `submitattestation`,
  `getcheckpoint`, and relay of attestations and equivocation evidence.
- **Verification load.** About 4 s per proof (`payments.md:181-183`) x the number of bonds per day.

### 5.3 Proving cost estimate (not measured)

*Measured in P2: see "P2 status" below. An attestation is about 0.9x a 1x1 payment, not 0.4-0.8x.*

- The 1x1 payment proof takes 92 segments and the 8x8 takes 723. That is roughly linear, at about
  90 segments per input+output pair (`results/proof-1x1`, `proof-8x8`).
- A stake attestation with one bond and a public claim opening needs:
  - one Merkle path of depth 32 (SHA3-512);
  - a note commitment and two nullifier-style hashes (bond and vote);
  - one ML-DSA-87 verification;
  - a few framing hashes.
- It has **no** ML-KEM encapsulation or AES-GCM envelope (the claim uses a public opening), no
  origin path and no conservation.
- My estimate is **0.4-0.8x of a 1x1 payment**:
  - about **8-20 min** and about 4 GB on the 20-core dev machine;
  - about **20-45 min** on 2 vCPU;
  - proofs of similar size (60-85 MB), because dev proof size is dominated by the proof system,
    not the relation.
- I have not measured how the payment cost splits between ML-DSA, ML-KEM, AES-GCM and hashing, so
  treat the 0.4 lower bound as optimistic. **Measure it in phase P2 before you commit to D3.**
- Bond creation and exit cost about one 1x1 payment each.

---

## 6. Security and privacy analysis

### 6.1 Nothing-at-stake and long-range attacks (PoW + checkpoints)

- **Nothing-at-stake.** Attesting on two forks for the same epoch produces two attestations with
  the **same vote nullifier** and different `decision_digest`s, which is accountable evidence.
  Under S2, two conflicting final checkpoints need >= 1/3 of `W_elig` to equivocate, and that
  weight is forfeited (accountable safety). This only works if evidence is
  **durable**, which the architecture requires ("durable anti-equivocation", APX-A:63). Concretely:
  - evidence can be included for U epochs;
  - nodes keep the nullifier/decision pairs for the window;
  - the U-epoch lock guarantees the bond still exists to be forfeited.
- **Long-range.** Checkpoints are attestations *included in PoW blocks*, and fork choice is "most
  work among chains consistent with my finalized checkpoints" (`parent-chains.md`: "nothing
  reorganizes across finality").
  - An attacker holding old unlocked bond keys can sign alternative old checkpoints, but those
    signatures are only valid inside a chain containing them. That chain must out-work the honest
    chain from the fork point across three PoW families, the same as without staking.
  - Checkpoints therefore add protection (no deep reorg for synced nodes) and do not create a new
    weak-subjectivity requirement for fresh nodes.
  - This argument is mine and needs review. It assumes fresh nodes follow work first and accept
    only checkpoints embedded in that work.
- **New power that S2 creates.** A >= 2/3 stake supermajority can finalize a minority-work fork
  between checkpoints, provided some miners include its attestations. A >= 1/3 minority can stall
  finality. A stall is safe in itself: PoW continues and the depth rule still governs anchors.
  But APX-F:2312 forbids a "transparent fallback", so a stall must *never* degrade privacy; it
  only delays finality.
- **Censorship by miners.** Miners can drop attestations. Defenses: the window is about 1380
  blocks across three families; anyone can include an attestation; and an optional fee is
  possible. A censoring coalition needs most of the blocks across families for most of a day.
- **Bootstrap** (a base gate, APX-A:63). At genesis there are no bonds, so S1 is the only possible
  start. S2 needs a threshold rule, for example `W_elig >= X%` of outstanding supply, plus your
  judgment, because **concentration cannot be observed privately**. This is D14.

### 6.2 Slashing mechanics (D8) [proposal]

- A private bond cannot be seized by identity. So each attestation publishes a tag
  `t = a + c*k (mod q)`, where:
  - `k` is a bond-level secret committed in the bond;
  - `a = PRF(k, epoch, duty)`;
  - `c = H(decision)`.
- Two different decisions in the same epoch and duty reveal `k`. This is the classic
  double-spend identification technique (Chaum-Fiat-Naor), not a new VRF or aggregate key.
- From `k`, nodes:
  - blacklist the bond's future vote nullifiers;
  - refuse its exit (the exit proof reveals `H(k, "exit")`), so the bond is forfeited;
  - refuse its unmatured claim openings, which carry `H(k, e)`-style tags.
- This changes the vote nullifier derivation, so it needs a new domain. That is acceptable because
  no bonds exist on any chain.
- Downtime is not slashed. A missed epoch only forfeits that epoch's reward.

### 6.3 Grinding

- The checkpoint target is deterministic and there is no leader or committee lottery, so there is
  no randomness to grind.
- The snapshot is the finalized root of the previous epoch and activation is >= 2 epochs later, so
  bonds cannot time themselves into an epoch.
- If committee sampling is ever added to reduce proof volume, it would need public randomness
  that miners can grind. Revisit this then; APX-F:2312 also rules out a new VRF.

### 6.4 Stake concentration

- Weight is linear in stake (`stake.rs`, test `stake_weight_is_linear_under_partition...`), so
  splitting gains nothing and merging loses nothing.
- There is no delegation in v1 (D10). Pools would concentrate voting keys, and the `BondPolicy`
  comment anticipates delegation (`note.rs:63-64`), so it can come later.
- Privacy means nobody can measure the Nakamoto coefficient of stake. That is an inherent cost of
  confidential checkpoints, and it is the main reason S2 needs an explicit, separate decision.

### 6.5 Privacy leakage (summary)

| Leak | Mitigation |
|---|---|
| Public `voting_key_binding` in the dev statement links all of a bond's epochs | Make it private (section 3.3). |
| Public per-bond weight, or multi-bond sums | Denominations; one bond per proof. |
| Public bond terms | Small menu; epoch-aligned cohorts. |
| Same node, same IP, same time every day | Randomized submission; relay. |
| Claim recipient | Fresh one-time capability per claim. |
| Exit links to a creation cohort | Unavoidable, but cohort-sized. |
| Hot node compromise deanonymizes its bonds | Inherent to hot keys; can't spend. |

### 6.6 Interaction with the SOAP treasury rule

- SOAP takes 100% of the **parent** coinbases (`parent-chains.md:18`). Staking is paid only from
  the native 30%. The two never mix, and no treasury funds back staking rewards.
- Buybacks put z0 into the treasury. If the treasury stakes, it accumulates checkpoint weight under
  a single key-holder, which is the opposite of confidential, distributed checkpoints. I recommend
  a published policy that the treasury does not stake (D13). Privacy makes this unenforceable on
  chain.
- eCash's own 10% staking payout (`parent-chains.md:40`) is an eCash rule and is unrelated.

---

## 7. Implementation plan (phases)

| Phase | Scope | Crates / artifacts | Pins |
|---|---|---|---|
| **P0** | Decisions D1-D14 | This doc | none |
| **P1** | Relation v2 (dev, native): Statement v2 (section 3.3), bond creation relation (public denomination/terms, term-menu and activation constraints proven over the hidden policy), bond exit relation (replaces `BondSpendUnsupported`), equivocation tag, new vote-nullifier domain, test vectors | `z0-relation` (`stake.rs`, `note.rs`, new `bond.rs`, `transport.rs` transport like `transport.rs`) | none |
| **P2** | Guests and measured cost: `pipeline/guest-bond` (create/exit) and `pipeline/guest-stake` (attest+claim), with real proofs and timings. **Decide D3 with the measured numbers.** | `pipeline/`, `z0-openvm-prover` | **New pins** `bond_vk` / `stake_vk` plus `exe_commit`s in `network.json`. The **payment pin is unchanged**. Extending the payment guest instead would re-pin payments and reset the dev network, so I reject it. |
| **P3** | Epoch accounting (section 2.2): `B_e` accumulation, `issue_staking_claims(epoch, amount)` with `Sum <= B_e`, expiry of unearned budget, golden vectors in the reference model | `z0-core` (`accounting.rs`; `emission.rs` unchanged) | none |
| **P4** | Ledger: bond creation and exit transactions; public bond registry and `W_elig(e)`; per-branch vote-nullifier and slash-tag sets, reverted on reorg; attestation transactions with `Staking` openings; `SplitIssuance` still refuses `Staking` in the coinbase; equivocation evidence transaction; S1 checkpoint tally (informational); `state_digest` v4; block limits for attestations (separate from `MAX_BLOCK_PAYMENTS = 256`) | `z0-ledger` (`lib.rs`, `issuance.rs`, journal) | verifies the P2 pins |
| **P5** | Node: epoch clock (from heights, not time), attestation mempool and relay, RPCs, staking daemon with anti-double-sign DB, randomized submission | `z0-node` | none |
| **P6** | Wallet: Stake / auto-attest / Claim display / Unstake; staking keystore separate from auto-lock | `z0-wallet`, `z0-wallet-gui` | uses the P2 guests |
| **P7** | **S2 finality** (separate upgrade, D14): certificates drive `Ledger::finalize`; fork choice respects checkpoints; the depth rule stays only for anchor eligibility, or is retired | `z0-ledger`, `z0-node`, `z0-mining` (fork choice) | none |
| **P8** | Later: governance duty IDs; fast locks via session keys (section 2.3) | all | possibly a new stake guest version |

Prerequisite before any public staking: dev proofs of 60-85 MB per attestation do not scale.
100 bonds already cost about 6-8.5 GB per node per day. Production proof compression or recursion
(cryptographer brief items P17-P20, all OPEN) is a gate for public release, not for the dev.

---

## 8. Honest uncertainties

- The stake proof cost (section 5.3) was an estimate; P2 measured it (about 0.9x a 1x1 payment per attestation).
- The long-range argument (section 6.1) and the equivocation tag (section 6.2) are my proposals and
  open cryptographic questions (`crypto-review.md`).
- Reading "fullquorumdenominator/epochs-rounds" (APX-F:2312) as "denominator = full eligible
  weight" is an interpretation of a terse token list.
- Whether the epoch claim counter fits "no protocol pool" is your call (section 2.2).
- "Aegis" is undefined in the sources I read.

---

## P3 status (2026-11-26): epoch accounting in `z0-core` (done)

Implemented in `crates/z0-core/src/staking.rs` (`EpochSupplyState`). It is accounting only and is not wired into the ledger (P4). Details are in `docs/issuance.md` under "Staking: epoch accounting".

- **API.**
  - `EpochSupplyState::{genesis, new(issued, burned, current_epoch, &[EpochStakingBudget])}`
  - `issue_block(h, coinbase_staking = 0)` returns `EpochBlockIssuance`
  - `issue_staking_claim(e, amount)` returns `StakingClaim`
  - `block_budget(h)`, `burn`, `claimable(e)`, `epoch_budget(e)`, `open_epochs()`, `reserved_staking()`, `unreserved_capacity()`
  - `staking_epoch(h)`, `last_claim_epoch(e)`, `STAKING_EPOCH_BLOCKS = 1440`, `STAKING_CLAIM_WINDOW_EPOCHS = 1`
  - errors: `StakingError`

  The section 7 name `issue_staking_claims` became the singular `issue_staking_claim`, called once per claim.
- **Claim window K = 1.** Claims for `e` are accepted only in epoch `e+1`, matching section 2.1/section 2.2. K is asserted at compile time to satisfy `K*1440 <= 10080` (K <= U = 7).
- **Cap rule: reservation** rather than a check at claim time. Open budgets are reserved against 63M, so the section 2.2 step 4 edge case ("a late claim that would cross the cap is refused") cannot occur. Instead, blocks near the cap are clipped earlier. Expired budget releases its reservation, but is never issued.
- **Coinbase staking** is refused in the epoch model (`CoinbaseStakingRefused`). `SupplyState::issue_block(h, earned)` is kept unchanged as the per-block model, and its golden vectors are unchanged.
- **Vectors.** There is a new `research/emission/staking_epochs.csv` (9 scenarios, 65 steps) from `reference_model.py --staking-epochs`, a separate code path. The default and `--legacy` outputs are byte-identical to before.
- **Open for P4:**
  - The ledger must persist the epoch counters per block (for reorgs) and bind them into `state_digest` (v4).
  - The `+60`-block start of the attestation window (section 2.1) is a ledger/proof rule; accounting only enforces epoch granularity.
  - The project lead should confirm the reservation rule's consequence near the cap: capacity released by expired budgets becomes available to later blocks' own subsidies, as unearned staking does today.

---

## P1 status (2026-11-26): relation v2 in `z0-stake` (done, native dev checks)

- **Where.** New crate `crates/z0-stake` (depends on `z0-relation`, which is unchanged). Keeping it
  separate guarantees the pinned payment guest is untouched; its exe commit was rebuilt after the change and
  still equals the pin `0x0072c4d5...f8dff1`.
- **Bond note.** Own opening/commitment domains (`z0.stake.bond-*`), native only: denomination, owner key
  binding, owner nullifier-secret binding, voting key binding, stake-secret binding, activation, unlock (exclusive),
  serial, blinding. A bond commitment can never be opened as a payment note; the payment relation still refuses
  bonds with `BondSpendUnsupported`.
- **Bond creation.** 1-8 ordinary payment inputs -> one bond, `Sum inputs = D + fee` (no change output; the wallet
  pays itself the exact amount first). Public: nullifiers, bond commitment, denomination, term, creation epoch,
  fee. Proven over the hidden policy: `D  in  {1k,10k,100k}`, `term  in  {30,90,180,360}`,
  `activation = creation + 2`, `unlock = activation + term`. The transport also checks input origins and
  10080-block reward maturity like payments.
- **Bond exit.** Allowed at epoch `>= unlock + 7`. Publishes the bond nullifier, the exit tag `H(chain, k)`, the
  denomination and one ordinary RecipientV2 output (commitment + ML-KEM envelope) of `D - fee`. Owner signature
  required; nodes refuse exit tags of slashed bonds.
- **Attestation + claim (statement v2).** One bond per proof; the bond attests epochs `[activation, unlock)`.
  Public: snapshot anchor, epoch, duty (`checkpoint_duty_id()`), checkpoint id, denomination, `B`, `W_elig`,
  vote nullifier `H(chain, k, epoch, duty)`, equivocation tag, session ML-DSA key, and the claim opening
  (`RewardRole::Staking`, byte-identical to `z0_ledger::RewardOpening`) of exactly `floor(D*B/W_elig)`.
  Private: the bond, voting key, owner, epochs. The staking daemon needs only the voting key and `k`.
- **Equivocation tag.** `t = a + c*k mod 2^255-19`, `a = H(k, epoch, duty)`, `c = H(epoch, duty, checkpoint)`.
  Two checkpoints in one epoch give `k`; the extraction is self-checking against the shared vote nullifier and
  yields the bond's future vote nullifiers and exit tag.
- **Vectors.** `crates/z0-stake/tests/vectors/stake-relation-v2.json`: 14 vectors (deterministic derivations,
  valid and refused transports for every relation, double attestation, equivocation pair, linkage pair).
- **Open cryptographic questions:** (1) the tag's single-use hiding of `k` (PRF keyed by `k` while `k` also
  appears linearly), modelled with SHA3-512 as a random oracle; (2) challenge collision resistance (255-bit,
  ~2^127); (3) vote nullifier and exit tag deliberately exclude the bond commitment (shared `k` between bonds
  means shared fate); (4) field arithmetic is not constant time; (5) origin-tree inclusion is reimplemented
  outside `z0-relation` (cross-checked in tests).
- **Open questions.** The exit rule follows the P1 instruction (`unlock + 7`); section 4's text ("attests for about
  T - U - 2 epochs") assumed the lock window inside the term instead. A bond now attests for the full term T and
  waits U epochs before exit. Claims of zero (`D*B < W_elig`) are refused rather than minted empty.

---

## P4 status (2026-11-26): ledger integration, S1 (done, dev-native verifier only)

Code: `crates/z0-ledger/src/stake.rs` (rules, registry, verifier trait), `lib.rs` / `journal.rs` /
`issuance.rs` (wiring), `crates/z0-mining` (`body_root_full`, `submit_full`, `template_full`),
`crates/z0-node/src/staking.rs` (epoch clock, stake pool), `rpc.rs`, `witness.rs`.

- **Not private, dev only.** Stake transactions are verified through `StakeProofVerifier` (like
  `PaymentProofVerifier`). The default `NoStakeVerifier` refuses all of them. The only other
  verifier, `NativeStakeVerifier` (feature `dev-stake-native`, off by default), takes the P1
  private prover transport as the "proof" and runs the P1 native relation on it: the
  staker's bond opening, stake secret k and keys are **revealed** to every node. z0d uses it only
  when built with the feature AND network.json sets `"dev_stake_native": true` on a `z0-dev*`
  network; otherwise it refuses to start. It must be replaced by the P2 guests.

### Formats

- **Stake section.** `Ledger::accept_block_full(parent, body, stake)`. A body without stake
  transactions encodes, hashes (`block_id`, `body_root`) and journals **exactly as before**; a
  nonempty section is appended after the reward openings: `count u32 | (kind u8 | statement len
  u64 | statement | proof len u64 | proof | reference_height u64)*`. `decode_body` refuses a body
  with a stake section (`decode_block_body` returns both), so old callers fail loudly instead of
  missing notes. `block_id_full` and `body_root_full` append the kind, statement and proof digests
  and the reference height of every stake transaction.
- **Kinds.** 1 BondCreate (`BondCreateStatement`, reference height r), 2 BondExit
  (`BondExitStatement`, r), 3 Attestation (`AttestationStatement` with the claim, r = 0),
  4 Evidence (`u32 len | statement | u32 len | statement`, proof framed the same way, r = 0).
- **Contexts** are derived by the ledger: bond create = (chain, protocol, tag, anchor, origin
  snapshot at r, r); bond exit = (chain, protocol, tag, anchor, r); attestation = (chain,
  protocol, tag, snapshot anchor, E, checkpoint id, B_{E-1}, W_elig(E)).
- **Checkpoint id** (section 2.1): `H("z0.ledger.checkpoint.v1", chain_id, E, block_id(E*L),
  block_id((E-1)*L))` with the ledger's framed SHA3-512. I read section 2.1's `C_{e-1}_id` as the block
  id at (E-1)*L, not the previous digest (the block id already chains the history).
- **Snapshot anchor** of epoch E: the note-tree root after the checkpoint block E*L.
- **Leaves.** Bond commitments enter the note tree (P1 proves bond membership against a note
  root). To keep leaf i of the note and origin trees the same note (wallet witness index), each
  bond also gets an `Ordinary` origin record that can never be used (no payment opening has a
  bond commitment). Order per block: reward outputs, payment outputs, then stake leaves in
  section order (bond, exit output, claim note; evidence adds none).
- **`state_digest` v4** adds the epoch counters (current epoch, open `B_e`/claims), a running
  digest of every applied stake transaction, and the registry, vote and slash counts. Existing
  `DurableLedger` journals written under v3 no longer replay (digest mismatch); z0d's block store
  replays blocks, not digests, and is unaffected.

### Rules as built

- **Epoch model for every block.** `EpochSupplyState` per block on each branch; the policy is
  called with the epoch budget (`RewardPolicy::check_budget`); `issued + reserved <= cap`.
  `SplitIssuance` still refuses `Staking` in the coinbase. Far from the cap nothing changes for
  existing chains; near the cap the reservation clips earlier (the ledger cap tests were
  rewritten for it).
- **Bond creation:** `creation_epoch = epoch(h)` and `epoch(r + 1) = epoch(h)` (a creation that
  misses its epoch must be re-proven); r in the payment window; final anchor as for payments;
  inputs spent in the shared nullifier set; denomination and term from the menus; duplicate bond
  commitments refused. Registry entry: commitment, D, term, creation, activation = creation + 2,
  unlock = activation + term, height.
- **W_elig(e)** = Sum D of registry bonds with activation <= e < unlock, minus slashed weight (below).
  Fixed before epoch e starts (bonds active in e were created by epoch e - 2).
- **Attestation:** only in blocks of epoch E >= 1 at heights `E*L + 60 ... (E+1)*L - 1`, with
  statement epoch E, the checkpoint duty, the canonical checkpoint id and snapshot anchor, `B =
  B_{E-1}`, `W_elig = W_elig(E)`, claim exactly `floor(D*B/W_elig)` (> 0), vote nullifier unused
  on this branch (double vote refused) and not derived from a slashed k. The claim note
  (`RewardOpening`, role `Staking`) is a reward-origin leaf (10080 maturity); the amount goes
  through `issue_staking_claim(E - 1, *)`. Tally per epoch (count, weight) is **information
  only** (getinfo / getstakinginfo); finality is unchanged (S2/P7).
- **Exit:** `exit_epoch = epoch(r + 1)`; the relation enforces `>= unlock + 7`; the bond nullifier
  joins the spent set; a slashed exit tag is refused forever. The output is an ordinary note.
- **Equivocation evidence:** two attestation statements; `extract_equivocation_key` (P1) gives k
  and checks it against the shared vote nullifier; that vote nullifier must have been accepted on
  this branch (it gives the bond's epoch E and D); both proofs are verified against the contexts
  their own statements carry (the second statement is from another branch). Effects: the exit
  tag joins the slash set (exit refused forever: the whole bond is forfeited), every later vote
  nullifier of k is refused, and D leaves W_elig(e) for `epoch(evidence) < e < u_min`.
- **Limits per block:** 128 attestations, 32 bond creations + exits, 16 evidence (separate from
  the 256 payments).
- Everything (registry, cohorts, vote nullifiers, slashes, tallies, epoch counters) is undone with
  its block on reorg.

### Node and RPC

- Epoch clock from heights only (`staking::epoch_of`, `attestation_window`).
- Stake pool (`staking::StakePool`): full ledger admission against the next block (proof
  included, cached as a fact), dedupe by nullifier / vote nullifier / exit tag / bond commitment,
  conflicts with pending payment nullifiers refused; templates take pool entries through
  `Ledger::select_stake_txs`; pruned after every new tip.
- RPCs: `getstakinginfo`, `getbond`, `submitbond`, `submitexit`, `submitattestation`,
  `submitevidence`; `getinfo.staking` (epoch, W_elig, recent tallies, pool); `getblocks` shows a
  `stake` count (and `stake_statements` with `statements: true`); `getblocktemplate` returns the
  full body including the stake section.
- **No relay yet.** Stake transactions are not gossiped (`p2p.rs` is being changed by another
  task); they must be submitted to a miner's node. Randomized submission and the staking daemon
  (anti-double-sign DB) are P5/P6. *(Superseded: see "P5/P6 status" below.)*

### Tests

- `z0-ledger/tests/staking.rs` (6): codec and unchanged block ids, refusal without a verifier,
  full lifecycle (bonds, activation, +60 window, claim = floor(D*B/W), double vote, wrong
  inputs, unknown-vote and non-equivocation evidence, slash, slashed vote, W_elig reduction,
  expiry of unclaimed budget, claim maturity, exit before/at unlock + 7, slashed exit), reorg
  reverting all staking state, journal replay, template selection. Plus the rewritten `tests::cap`
  (epoch model) and a coinbase-staking refusal test.
- `z0-node/tests/staking.rs` (2): the same flow end to end on z0d with fake PoW (~66k blocks,
  RPC only), restart replay; refusal without the opt-in and on non-dev networks.

### Open questions

1. **Slashed weight vs section 3.1.** section 3.1 says slashed bonds stay in the denominator; the P4 brief said
   to remove them. The ledger cannot know a slashed bond's unlock epoch (the registry entry is
   private), so it removes D only while every registry cohort that could hold the bond is still
   active (`u_min`); after that it stops subtracting rather than risk an undercounted W_elig.
   Open: keep this, or return to section 3.1 (never subtract)?
2. **Evidence needs an on-chain vote.** Evidence is accepted only if one of the two votes was
   included on this branch; equivocation entirely on other branches is not slashable here.
   No evidence time limit is applied.
3. **Claim voiding (section 4):** unmatured claim notes of a slashed bond are not voided; the payment
   relation has no hook for it. Needs a design (it would touch the payment pin).
4. **Bond creation epoch rule** (`epoch(r + 1) = epoch(h)`) forces re-proving across an epoch
   boundary; the alternative is to register with the proof's epoch, which shortens the
   activation delay for late inclusions.
5. **Dev-native exposure:** anyone seeing a dev stake transaction learns k and can link all of
   that bond's epochs. Acceptable only on dev networks until P2.
6. **v3 -> v4 digest** invalidates existing `DurableLedger` journals (not z0d's block store).

---

## P5/P6 status (2026-11-29): node relay, staking daemon, wallet (done, dev-native only)

Everything below runs against the P4 ledger with `NativeStakeVerifier`: **not private**. The
wallet and GUI say so ("DEV staking: not private until the stake proof engine (P2) lands").
Details for users: `docs/wallet.md`, "Staking".

### P5: node (`crates/z0-node`)

- **Relay inside the encrypted channel.** New `Msg::NewStemStake` / `Msg::NewStake` (kind,
  statement, proof, reference height). Every hop runs full admission (`Node::submit_stake`: the
  ledger check against the next block, proof included) and relays only what it admitted; a
  refused one is dropped without disconnecting, a malformed one disconnects.
- **Dandelion stem/fluff.** Attestations, bond creations and exits from the node's own RPC start
  on the stem; a stem node keeps them embargoed (pooled, conflicts refused, left out of its
  templates) until it sees them fluffed or its embargo timer fires. Equivocation evidence is
  fluffed at once.
- **RPC:** `getbonds` (the whole public registry and slashed exit tags, for wallet restore),
  `getvote` (accepted attestation by vote nullifier). Submissions via RPC are relayed.
- **Randomized submission** lives in the wallet's daemon (below), so z0d stays generic: each
  bond's attestation goes out at a random height in the first half of the window.
- Test: `tests/stake_relay.rs` (stem, fluff, admission at every hop, pruning after mining).

### P5/P6: staking daemon and anti-double-sign (`crates/z0-wallet`)

- `stake_daemon.rs`: per bond and epoch window, builds the attestation + claim with the P1 dev
  transport against `getstakinginfo`'s `attestation_context` (membership under the snapshot
  anchor, claim `floor(D*B/W)` to a fresh capability, session key and claim serial/blinding
  derived from the bond secrets, epoch and checkpoint: one message per checkpoint), signs it,
  checks it natively and submits it. CLI `z0-wallet staking-daemon`; the GUI runs it in the
  worker.
- **Anti-double-sign DB** (retained from the paused work, extended):
  `stake_history.rs` is an append-only, hash-chained, fsynced journal `(chain, duty, epoch,
  bond) -> (vote nullifier, checkpoint, message)`; `stake_signer.rs` enforces reserve (fsync) ->
  optional independent anchor -> sign -> full native check. Added: restore-barrier records,
  self-anchored open, daemon mode (several bonds, key per call), Windows support. The daemon
  records the journal tip in its encrypted log; a missing, damaged or rolled-back journal is
  moved aside and replaced by one with a barrier at the current epoch. Crash, reorg, restore and
  rollback cases are tested (`z0-node/tests/staking_wallet_e2e.rs`,
  `z0-wallet/tests/stake_journal.rs`, the retained `stake_{history,signer,ledger}.rs`).
- Not covered (stated in the UI): the same keys auto-attesting on two machines.

### P6: wallet (`crates/z0-wallet`, `crates/z0-wallet-gui`)

- `stake`, `bonds`, `unstake`, `recover-bonds`, `staking-daemon` (CLI) and the Stake / Claim
  page (GUI): denomination and term menus, exact-note check with a send-to-self, bond list with
  status, claims, missed epochs and estimates, unstake at unlock + 7, auto-attest switch with the
  online and slashing warnings.
- **Keys:** bond and claim keys derive from the wallet's spending keys, so any backup restores
  them (`recover-bonds` matches derived bonds against `getbonds`). Bonds, the keystore key and
  the auto-attest choice are in the encrypted v2 payload; the hot keystore `<wallet>.staking`
  (bond opening, `k`, voting seed, public claim capabilities) is encrypted under a separate key
  `K_s`, which the daemon keeps across the GUI's idle auto-lock.
- **Claims** go to a fresh derived capability per bond and epoch (section 3.2), are found by the
  scanner in the block's stake section, and are spent with their derived keys.

### Choices made here (may be revisited)

1. **Owner key = the wallet's key.** The bond's owner key (create/exit) is the wallet's own
   ML-DSA key; the P1 checker then refuses claims to the wallet's main capability, which fits the
   fresh-capability-per-claim rule anyway.
2. **Exact input, zero fee by default.** P1 has no change output in bond creation, so the wallet
   spends exactly one note of `D + fee`; the default fee is the `zero` tier.
3. **Barrier skips one epoch.** Any new journal (first use, restore, loss) refuses the current
   epoch. A restored wallet whose bond is active therefore misses at most one epoch's reward.
4. **Deterministic statements.** Session key and claim serial/blinding derive from `k` and the
   voting seed: with dev-native transports `k` is public anyway; under P2 they stay private.
   The session key is unused until fast locks (P8).

### Open

- A real two-machine equivocation is not preventable locally; only the warning exists.
- The random submission target is height-based (no wall-clock jitter beyond block timing).
- Hot keystore size: claim capabilities are precomputed for the whole term (about 3.6 KB per
  epoch, ~1.3 MB for a 360-epoch bond, hex). A smaller representation needs a design that still
  keeps claim spending keys out of the hot store.
- Bond creation that misses its epoch is dropped; the wallet does not re-prove it automatically.
- Everything still waits for P2 (private stake proofs); nothing here changes when it lands except
  the verifier and the transport the daemon builds.

---

## P2 status (2026-11-30): OpenVM bond and stake guests (done, NOT zero-knowledge; removed)

**Removed.** The OpenVM stake verifier, the z0d feature `openvm-stake` and its end-to-end test
are gone from z0d. Stake proofs are verified natively by the SA2 suites (`stake_suites`,
SA2-MAIN on main and test), and z0d refuses a network.json that still has `staking_proofs`.
This section is kept as the record of that phase.

Stake transactions can now carry real proofs instead of the P1 transport. The
staker's witness (bond opening, stake secret `k`, owner and voting keys, signatures, Merkle and
origin paths) stays on the staker's machine. **These proofs are NOT zero-knowledge.** They are
OpenVM v2.1.0 app proofs at the same parameters as the payment proofs (stock 100-bit
app parameters, below the PQ128 target), and OpenVM v2.1.0 native proofs are not established to
be zero-knowledge. What is gained: nothing publishes the raw witness any more. What is not gained
yet: a proof whose bytes provably leak nothing about it.

### Guests and pins

- `guest-bond`: bond creation or bond exit (the transport's framed domain selects the relation).
- `guest-stake`: attestation + claim.
- Each guest decodes the P1 transport, runs the unchanged P1 kernel (`check_transport_bond_create`,
  `check_transport_bond_exit`, `check_transport_attestation`) against the context carried in the input, and
  reveals only the 64-byte SHA3-512 digest of the public output. That digest covers
  the relation kind, the statement digest and the expected context, exactly like the payment
  guest. The verifier rebuilds it from the public statement and the context the ledger derived
  (`expected_transport_*_output`), so a proof binds one statement, one relation and one context. A
  witness that fails the relation panics the guest: no proof exists for it.
- **New pins**, separate files:
  - `pinned_bond_exe_commit.json`: `0x0041bdfd46f72b87b6e3cfc9aaa11c8a0f010e38418682ae7679f42c32c6fc49`
  - `pinned_stake_exe_commit.json`: `0x00089a7cf060d39c73552ed387319bbd3a1aa752276bfd880a747b0817998375`
  - `pinned_bond_vk_sha3_512.hex` and `pinned_stake_vk_sha3_512.hex`: `1ceb8770...73c0`. This is
    the same digest as the payment vk. The app verifying key depends on the VM config and the
    parameters, not on the program. The exe commit is what separates the three programs, and
    z0d refuses a configuration that pins one program for both roles.
- **The payment pins are unchanged.** The payment guest, rebuilt from the current tree, still
  gives `0x0072c4d5...f8dff1`.
- `z0-relation` and the payment guest are untouched. The guests depend on `z0-stake`
  as it was after P1.
- Tooling:
  - `host` `stake_fixture` writes prover inputs from the P1 vectors after re-checking them
    natively;
  - `verifier` gains `stake` (`ProgramPins`, `OpenVmStakeVerifier` implementing
    `z0_ledger::StakeProofVerifier`) and the CLI `z0-openvm-stake-verifier`;
  - `run-stake-pipeline.sh` runs build -> pin -> prove -> verify.
  The prover is the unchanged payment prover.

### Measurements (one real proof each, 20-thread dev box, `nice -n 10`)

| Proof | Guest | Segments | Prove (wall) | CPU time | Peak RSS | Proof size | Verify |
|---|---|---|---|---|---|---|---|
| Bond creation (2 inputs) | bond | 140 | 2844 s (47.4 min) | 4.9 h | 4.37 GB | 94.4 MB | 4.7 s |
| Bond exit | bond | 83 | 2110 s (35.2 min) | 3.0 h | 4.22 GB | 55.5 MB | 2.7-4.6 s |
| Attestation + claim | stake | 84 | 1549 s (25.8 min) | 2.9 h | 4.36 GB | 56.4 MB | 3.9-5.0 s |
| *1x1 payment (for comparison, 2026-11-25)* | payment | 92 | 1194 s | | 4.27 GB | | |

- **Contention.** All three ran while other builds and tests were running. The 1-minute
  load was about 17-26 on 20 threads, and the prover got 5.2-6.6 cores. Treat the wall times as
  upper bounds. An uncontended run should be closer to the payment figure per segment (about
  13 s per segment on this box).
- **Segments are the stable measure.** The ratio to a 1x1 payment (92 segments) is:
  attestation 0.91x, exit 0.90x, creation with 2 inputs 1.5x.
- **section 5.3 was optimistic.** It estimated 0.4-0.8x for an attestation. Dropping ML-KEM, AES-GCM, the
  origin path and conservation saves little. Most of the cost is evidently shared with payments
  (the ML-DSA-87 verification and the SHA3-512 work), but I did not profile the split.
- **Proof size** tracks the segment count (about 0.67 MB per segment at 1 GiB segments).
- **End-to-end run on z0d** (same day, at a 1-minute load of 12-46). The real-node proofs were:
  - bond creation with **1 input**: 1849 s, 54.3 MB;
  - attestation + claim: 2166 s, 62.4 MB;
  - exit: 3142 s, 61.5 MB.

  Peak RSS of the whole test was 4.43 GB. The variation against the table is contention, plus a
  different input and path shape.
- Raw data: `pipeline/records/p2-stake/` (time output, exe commits, proof hashes and sizes).

Each attestation needs one proof per bond per epoch. At these numbers that is about:
- 25 minutes wall time and 3 CPU-hours on a 20-thread desktop;
- 4.4 GB of RAM;
- 56 MB on chain per bond per epoch.

So with D3 = 1440-block (about 24 h) epochs, one bond keeps a desktop busy about 2% of the
day. On 2 vCPU the payment pipeline measured about 33 s per segment, so an attestation (84 segments)
should take about 45-50 minutes there. That fits easily inside the 1380-block window. (The
CPU-hours above are inflated by the contended runs.) Shorter epochs scale the CPU and chain cost up linearly. The chain cost
(100 bonds ~ 5.6 GB per day) remains the gate for public staking, not the proving time.

### Integration

- **z0d.** New feature `openvm-stake`, plus network.json
  `staking_proofs {bond: {vk_path, vk_sha3_512, exe_commit}, stake: {...}}`, analogous to
  `payments`. When it is set, the ledger and the stake pool verify every stake transaction with
  the OpenVM verifier. Evidence carries two attestation proofs.
- **Startup refusals.** The selection lives in `crates/z0-node/src/stake_verifier.rs`. z0d
  refuses to start when:
  - the build lacks the feature;
  - a key file does not match its pin;
  - both `staking_proofs` and `dev_stake_native` are set;
  - bond and stake pin the same exe commit.
- **Reporting.** `getstakinginfo.verifier` is `openvm`, `dev-native` or `none`, and z0d prints
  it at start.
- **Wallet.** New file `crates/z0-wallet/src/stake_prover.rs`. When the node reports
  `openvm`, the wallet still builds and checks the P1 transport locally, but feeds it to
  `z0-openvm-prover` with the bond or stake guest. It goes through the same private work directory
  and input wiping as payments, and the wallet submits `app.proof`.
  - Library entry points: `create_bond_proven`, `exit_bond_proven`, and
    `StakingDaemon::set_prover` / `step_until` (cancellable).
  - CLI: `stake`, `unstake` and `staking-daemon` take `--prover --openvm-toml --bond-vmexe
    --stake-vmexe` (or `Z0_PROVER`, `Z0_OPENVM_TOML`, `Z0_BOND_VMEXE`, `Z0_STAKE_VMEXE`).
  - The wallet refuses before signing when the node needs proofs and no prover is configured.
  - Dev-native nodes still get the transport.

### Tests

- `pipeline/verifier/tests/stake.rs` (5, real proofs, env-gated) checks:
  - each proof verifies under its own pins and through the ledger trait;
  - an attestation proof is refused under the bond pins and under the payment commit;
  - a bond proof is refused as an attestation, and a creation proof as an exit;
  - another valid statement (next epoch) is refused, and so is the right statement under each
    of six changed context fields, a flipped statement byte, and another parent height;
  - public values rewritten to another statement's digest are refused, as are a dropped
    segment, swapped segments, byte flips and truncation;
  - unpinned key bytes and a wrong digest are refused.
  All 5 pass on the three real proofs (33 s).
- Guest refusals (execution): refused vectors (`attestation_claim_plus_one`,
  `bond_exit_before_unlock`) and an attestation input fed to the bond guest all panic, so they
  cannot be proven.
- `crates/z0-node/tests/staking_openvm_e2e.rs`:
  - The real-proof test is ignored and env-gated like `payments_e2e`. On z0d, with the pins in
    network.json, it runs bond create -> attest + claim (epoch 9) -> exit (epoch 46). Each proof
    is made by the external prover against the node's own contexts.
  - On the way, z0d refuses: the unproven P1 transport, the bond proof at another reference
    height, a flipped proof byte, the attestation proof under another statement of the same bond
    and epoch, a bond proof as the attestation, a creation proof as the exit, a double vote, and
    a repeated exit.
  - A restart replays the stored blocks, re-verifying every proof. It passed on 2026-11-30 (7436 s in total, including three live proofs and about 66k fake-PoW blocks), and the replay that re-verified all three proofs took 147 s.
  - The configuration-refusal test runs by default.
- Unchanged and passing with the changes: `staking`, `stake_relay`, `staking_wallet_e2e`,
  `node`, and the wallet's `stake_prover` unit tests (fake prover).

### Still exposed, and the path to privacy

- **The proofs are not zero-knowledge.** A STARK proof's openings are functions of the
  execution trace, and the trace contains the witness. Nobody has shown that these openings
  hide it. Treat a stake proof like a dev payment proof: it is much better than a published
  witness, but it is not a privacy guarantee.
- **Public by design (D11)**, in every statement:
  - bond creation: input nullifiers, the bond commitment, denomination, term, creation epoch
    and fee;
  - bond exit: the bond nullifier, the exit tag, the denomination, the output note and its
    envelope;
  - attestation: the snapshot anchor, epoch, checkpoint, `B`, `W_elig`, vote nullifier,
    equivocation tag, session key and the public claim opening.
  `k` itself is no longer revealed, so attestations of one bond are no longer linkable through
  the witness. They remain linkable through timing and network metadata, and through anything a
  non-ZK proof might leak.
- **Proof size** (above) is the same order as payments, every epoch per bond. Compression or
  recursion (cryptographer brief P17-P20) is still the gate before public staking (section 7).
- **Path:**
  1. M7 dedicated AIRs in `payment-air`, once its sub-AIRs exist. The stake relations need
     the same parts as payments: SHA3 sponge, depth-32 Merkle path, ML-DSA-87 verification, and
     for exit the ML-KEM + AES-GCM envelope. They need no conservation and no origin path, except
     bond creation. On the measured Keccak AIR rate (~12.7 ms per permutation) that means
     seconds, not minutes.
  2. The ZK/PQ128 parameter set from the backend fork (M2-M4: masked sumchecks, HVZK-WHIR).
  3. Compression.
  Each step needs new pins (a new stake suite), and the relations and public outputs stay as
  they are.
- **Open items:**
  - The GUI still uses the dev-native path. Its Stake page and in-worker daemon would block the
    worker for the length of a proof, so they need the send flow's prover thread. Against an
    OpenVM node the GUI refuses with a clear message.
  - The wallet's `PROOF_NOTICE` says that proofs use the 100-bit, non-zero-knowledge parameter
    set until the PQZK suite activates. The GUI shows it on the About page; the Stake page
    warns only when the node verifies stake natively (dev networks).
  - Bond creation must be proven and mined in the epoch of `r + 1` (P4 open question 4). A
    proof of 35-50 minutes takes about 35-50 blocks of the 240-block payment window, so it
    fits, but a creation started near an epoch boundary will miss.
  - D3 (epoch length) can now be decided with measured numbers (above).

## Open-ended bonds status (2026-12-03): stake statement v3 (built)

The project lead decided against fixed terms (`docs/staking-ux.md` section 3, Q5). On chains with note
version 3 every bond is open-ended (term 0, unlock `u64::MAX`, v3 menu from 100 Z0); the owner
ends it with an unbond request (stake kind 8, owner-signed, no fee) mined in epoch E; the bond
leaves `W_elig` and joins the ended set at `max(E + 1, activation)` and exits from E + 8. Each
v3 attestation (and registration) proves its bond is not in the ended set of its epoch. Built in
`z0-stake` (`unbond.rs`, `ended.rs`, `attest.rs`, `bond.rs`, `params.rs`, `transport.rs`),
`z0-ledger` (`stake.rs`: requests, ended set, exit check, `W_elig`, state digest v6), node RPC
(`submitunbond`, `getunbond`, `getunbonds`, `getendedset`, `getstakinginfo` fields), stake-air
(attestation v3 variant, new `unbond` program; the creation and exit AIRs are unchanged, only
their public-value checks follow the chain kind), wallet and daemon. Tests:
`crates/z0-ledger/tests/open_bonds.rs`, `crates/z0-stake/tests/open_bonds.rs`, stake-air
`tests/unbond_air.rs` and the note-3 runs of the other differential suites. Note version 2 chains
keep fixed terms unchanged.

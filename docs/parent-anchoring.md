# Parent anchoring and modular merged mining: design

Status: DESIGN (2026-11-30, revised the same day with the project's refinements), adopted with
the recommended answers to Q1-Q15, then **narrowed by the project's anchor-set decision below**.
A dev-grade implementation exists; see section 8 "Implementation status" and section 9 "Dev
deploy recipe".

> **Decision (2026-11-30, revised 2026-12-07): the approved anchor set.**
> - **Registered:** DigiByte (SHA256d and Scrypt lanes, all five algorithms verified), Dogecoin
>   (Scrypt, as a parent or a co-child anchor), Quantus (QPoW) and, since 2026-12-07, Litecoin
>   (Scrypt, parent; registry id 4).
> - **The parent always pays (2026-12-07).** Every SHA256d and Scrypt seal names exactly one
>   parent anchor: the AuxPoW parent header is a fresh block of a registry chain and its
>   coinbase pays that chain's treasury 100%. Every declared anchor must pass, so a declared
>   DOGE co-child pays the DOGE treasury too. A co-child alone no longer qualifies a seal. A
>   Scrypt pool picks its parent: DigiByte-scrypt, Litecoin or Dogecoin. None is required.
> - **Dropped from the consensus registry:** eCash. eCash or BC2 can come back later as
>   registry entries at an activation height; the registry stays generic (the `Bitcoin80`
>   format, the Bitcoin/Litecoin retarget and ASERT rules are implemented for that).
> - **Treasury (main/test profiles):** DigiByte `dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9`
>   (P2WPKH, script `0014793a6950cd8b390923dbde45e8d1d01357a764f2`), Dogecoin
>   `DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj` (P2PKH, script
>   `76a9146f0eb21fc9ac9463d96da8dc42e08862c5798af488ac`), Quantus
>   `qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD` (SS58 prefix 189, account
>   `3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb`), the wormhole account of the inner hash
>   `0xf44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b` that QPoW miners pass as `--rewards-inner-hash`. R5 accepts a
>   Quantus seal whose rewards preimage hashes to that account. Litecoin
>   `ltc1q2pf74ee59ret0g8735dz4m37xh99exyzyu3vgv` (P2WPKH, script
>   `00145053eae73428f2b7a0fe8d1a2aee3e35ca5c9882`, `LTC_TREASURY` in
>   `crates/z0-node/src/anchoring.rs`). Single-key, not the recommended 2-of-3 (Q8); recorded
>   in `mainnet-plan.md` 2.2.
> - **Dev:** a dev network keeps eCash and Litecoin regtest parents with anchoring OFF.
>
> Where the text below lists eCash or BC2 as anchors, read it as "a possible later registry
> entry". Where it describes a DOGE-only seal with a synthetic parent, that shape is no longer
> valid: Dogecoin is a parent itself or a co-child under a registered parent. The revenue comparison of 3.6 stays as the record of why DOGE matters most. It answers the project requirements of 2026-11-30 and builds on `parent-chains.md`,
`finality-design.md` and `mainnet-plan.md`.

Facts marked **[verify]** come from memory, not from upstream source read for this document. They
must be checked against that chain's source (and, for market figures, live data) before anything
is activated.

## Summary (one page)

**The problem.** Today z0 checks four things about a seal:

- the parent header meets the z0 target;
- the parent coinbase commits to z0;
- 100% of that coinbase goes to the treasury (SOAP);
- the seal's family matches the header.

z0 never checks that the parent header belongs to a **real** chain. A miner can invent a "parent"
block that no parent node ever sees and mine z0 with it. It costs exactly the same hashes as
honest mining, and the miner needs no parent node. Under SOAP the honest pool gives its whole
parent reward to the treasury, so faking is never more expensive than mining honestly. The
design rule "z0 is mined only while really merge-mining a real chain" is therefore not enforced
today.

**What must be enforced (2026-11-30).** z0 work must be done **on a real, healthy chain
of the family, at its recent tip**. Whether that parent block then wins its own chain does not
matter: shares that miss the parent's target are fine, and z0 rewards do **not** depend on parent
blocks being found or confirmed.

**The fix: header anchoring, made deterministic.**

1. **Relay.** z0 blocks carry the headers of each chain in the family's **anchor set**. Every z0
   node checks their linkage, proof of work and difficulty. The z0 chain itself therefore holds a
   light-client view of each approved chain, and every node sees the same view. Plain z0 nodes
   need no parent node.
2. **Anchor rule (block validity).** Each seal must prove that its work extends a real recent tip
   of **at least one** approved chain of its family:
   - the tip is at most N blocks behind the relayed best tip;
   - the chain is "healthy": its tip is recent and its difficulty is above a registered floor;
   - the work uses that chain's real difficulty bits;
   - that chain's coinbase pays the treasury.
   An anchor can sit in one of two positions:
   - **parent position:** the AuxPoW parent header itself (DGB, XEC, BC2, LTC, DGB-scrypt,
     Quantus);
   - **co-child position:** another chain's block in the same merged-mining tree, e.g. Dogecoin
     next to z0. The seal then carries the DOGE header and its tree path.
3. **Anchor sets** (consensus):
   - **SHA256d:** DGB (SHA256d algo) **or** XEC. A pool runs DGB + z0 or XEC + z0. eCash is
     already implemented; BC2 can be added later.
   - **Scrypt:** LTC, DGB-scrypt and DOGE. A pool running LTC + z0, or DOGE + z0, or all three,
     may mine z0.
   - **QPoW:** Quantus.

**Scrypt revenue: Litecoin or DigiByte-scrypt?** Data from whattomine and CoinGecko, 2026-11-30
10:05 UTC (section 3.6). Per GH/s of Scrypt, per day:

| Chain | USD per GH/s per day |
|---|---|
| LTC | $0.0606 |
| DGB-scrypt | $0.0535 |
| DOGE | $0.5125 |
| **LTC + DOGE** | **$0.573** |
| **DGB + DOGE** | **$0.566** |

- **The parent choice barely matters for revenue.** As a parent alone, LTC earns **13% more** than
  DGB-scrypt. With DOGE as the child, the gap is only **1.2%**.
- **DOGE is about 89% of Scrypt-lane revenue.** So the biggest revenue decision is to **declare
  DOGE as an anchor**, which puts its coinbase under the consensus SOAP rule, rather than leave it
  as an unenforced pool-side child.
- **Recommendation:** Litecoin as the default parent, for its 13% more parent revenue,
  liquidity, security and existing LTC+DOGE pools, with **DOGE declared as a co-child anchor**.
- **Switching:** DGB-scrypt stays in the anchor set, so the lane can switch by config with no
  fork.
- **Hashrate scale:** at 1 TH/s, LTC + DOGE is about $573/day. Small scrypt AuxPoW children
  (Pepecoin, Dingocoin, Luckycoin) together add about 0.1%.

**Children.** Every chain that is not acting as an anchor is **pool-side**: Dogecoin as a plain
sibling, Namecoin, Unobtanium and so on. A pool adds, removes and enables them in its config,
with a dynamic merged-mining tree, and z0 never notices. Only the anchor set (which chains count
as real merged mining) lives in consensus. Child revenue is **not** enforced by z0, and this
document says so plainly. It is made visible instead through pool accounting and a public
dashboard.

**Switching parents** within a family's anchor set is pool configuration only. Adding a chain to
an anchor set is an activation-height upgrade (a hard fork). Removing one is a soft fork.

**Cost to z0 nodes.** About 3.4 MB of relayed headers per day (about 1.2 GB per year), most of
it Quantus and Dogecoin. It is prunable below final staking checkpoints. Verification takes
milliseconds per block.

**Plan.** Dev (regtest/dev parents) -> `z0-test` on public testnets for at least 4 weeks ->
mainnet with anchoring active from genesis. Open questions are in section 7.

---

## 1. Threat analysis: fake-parent mining today

### 1.1 What z0 checks today (`z0-mining`)

`Chain::submit_full` (`chain.rs`) checks:

- **AuxPoW (SHA256d, Scrypt), `auxpow.rs`:**
  - the coinbase is merkle-bound to the 80-byte parent header;
  - the scriptSig carries the z0 tree root after the unique `fabe6d6d` marker;
  - the parent version does not carry z0's chain id;
  - `hash(parent header) <= z0 target`.
- **QPoW, `z0-qpow`:** the unsealed Quantus header plus the nonce (high 256 bits = the z0
  commitment) meet the z0 target.
- **Treasury, `treasury.rs`:**
  - AuxPoW: the treasury script receives at least 100% of the coinbase output total, or 58% if
    the eCash miner fund is visibly paid;
  - QPoW: the rewards preimage is the treasury's.

`auxpow.rs` states: *"The parent block winning its own chain is NOT checked and NOT required."*
That part stays true in this design. What is missing is any check of the parent header's
`prev_hash`, `bits` or time, or of the Quantus `parent_hash` and `number`.

### 1.2 The attack

A fake-parent miner runs a z0 node and has hashrate. It builds a header with any `prev_hash`
(zeros will do) and any `bits`, a coinbase paying "100% to the treasury", and the z0 commitment.
It then hashes to the z0 target. For QPoW it fills a Quantus header with arbitrary fields and the
treasury preimage. Every check above passes.

### 1.3 What it costs

| Cost item | Honest SOAP pool | Fake-parent miner |
|---|---|---|
| Hashes per z0 block | 1 / z0 target | the same |
| Parent node (disk, bandwidth, operations) | yes | no |
| Parent block reward | 100% to the treasury | none to lose |
| Stale work from parent tip changes | yes | no |
| z0 reward | full | full |

Faking is weakly cheaper. Hashrate rented from a marketplace can mine z0 without touching any
parent chain.

### 1.4 Effect on treasury revenue

- **Revenue is zero for faked blocks.** Treasury revenue comes only from parent blocks that
  z0-committing hashrate really finds and publishes. With fakes it can be zero while z0 is fully
  mined. "SOAP enforced by consensus" then holds for the form of the coinbase only.
- **eCash-rate gap** (`treasury.rs`): the reduced 58% rate can be claimed on any SHA256d chain,
  because z0 does not know which chain a parent is. This is a special case of the same problem.
- **Under-claiming:** a coinbase may claim less than the subsidy, so the treasury gets "100%" of
  a small total. It is griefing, not profit, but it is not prevented.

### 1.5 Effect on "permissionless"

Fake-parent mining is, ironically, maximally permissionless. The project's goal is narrower:
**anyone may mine z0, but only by merge-mining a real chain of the family.** That stays
permissionless if three things hold:

- the condition is a public rule every node checks from public data;
- no signer, oracle or allowlist is involved;
- stock parent nodes suffice. Quantus is the exception: it needs the existing public job-header
  patch.

### 1.6 What no consensus rule can do

- **Prove that a pool runs a node.** It can prove the work was built on a real recent tip with
  real difficulty and a treasury-paying coinbase. A pool that does that with someone else's node
  is fine.
- **Force publication of parent blocks found.** By design, z0 rewards do not depend on it.
  Section 4.3 covers what this means for revenue and how it is made visible.
- **Force hashrate to merge-mine at all.** Mining the parent without z0 keeps the whole parent
  reward and earns no z0.
- **Enforce child revenue** (section 4.5).

---

## 2. Mechanism options

Words used:

- **Anchor:** the block a seal's work builds on in an approved chain: the AuxPoW parent header's
  `prev_hash`, a co-child header's `prev_hash`, or the Quantus header's `parent_hash`.
- **Parent-grade seal:** a seal whose hash also meets the anchor chain's own target.
- **N:** how many blocks behind the relayed best tip an anchor may be.

### 2.a Light header clients of each approved chain (chosen)

z0 verifies parent headers and requires each seal to extend a recent real tip with real
difficulty. What can be verified light:

- **Litecoin:** fully.
  - 80-byte headers, scrypt PoW (already in `auxpow.rs`).
  - Retarget every 2,016 blocks with a 4x clamp, computed exactly from headers.
- **DigiByte:** five algorithms share one header chain: SHA256d, Scrypt, Skein, Qubit and
  Odocrypt **[verify]**.
  - The algorithm is in the version field.
  - The link hash is SHA256d for every algorithm; the work hash is per algorithm **[verify]**.
  - Difficulty is per-algorithm MultiShield, computable from headers **[verify]**.
  - z0 has SHA256d and scrypt today. Skein, Qubit and Odocrypt would be new consensus code;
    Odocrypt changes its function on a time schedule. See 3.4 for why all five are needed.
- **Dogecoin:** 80-byte headers with AuxPoW.
  - The work of a merged-mined DOGE block is in its AuxPoW: parent header, coinbase and branches.
  - To weigh DOGE headers, the relay carries each header's AuxPoW, about 0.8 KB **[measure]**.
  - DigiShield per-block difficulty, computable from headers **[verify]**.
- **eCash / BC2:**
  - Bitcoin-format headers, SHA256d.
  - eCash ASERT is computable from headers. RTT is local policy only **[verify]**.
  - Avalanche can park a most-work block; this is rare, and the relay follows most work.
  - BC2: everything **[verify]**.
- **Quantus (Substrate):**
  - Verifiable from the header plus the seal: `parent_hash`, `number`, the roots, the digest, its
    Poseidon hash and the QPoW hash (`z0-qpow` already does this).
  - Not in the header:
    - the required difficulty, which is runtime storage (`pallet_qpow::CurrentDifficulty`);
    - the timestamp, which is an inherent extrinsic. Both were read in `vendor/quantus-chain`.
  - A light client proves the difficulty with a **storage read proof** against the anchor's
    `state_root`, from the stock `state_getReadProof` RPC. z0 must implement the Quantus
    state-trie hasher **[verify which hasher]**.
  - Quantus nodes finalize 100 blocks behind the best block (`MaxReorgDepth = 100`) and never
    reorganize past that.

**The flaw of plain (a), and its fix.** If each z0 node follows the parent chains itself,
"within N of the tip" depends on when that node heard of the tip:

- honest nodes can disagree about the same block, which splits the network;
- a node syncing months later cannot re-evaluate "recent".

The fix is **(d1)**: put the headers **into** z0 blocks, so validity depends on z0 chain data
only. A node's own parent-node connection then serves only as its **header feed**, the place its
templates get new headers from.

### 2.b Deferred proof that the parent block was confirmed

The idea: release a z0 reward only if its parent-grade parent block (or the anchor) is confirmed
on the parent chain before the 1-week maturity.

**Not adopted as the mechanism (2026-11-30).** What matters is that a real, healthy chain
is mined alongside z0, not whether the parent block wins. It also has costs:

- it would forfeit honest orphaned blocks;
- it needs a pending-reward ledger change;
- it does nothing for shares.

What remains of the idea is a **transparency monitor** (4.3) that reports parent-grade seals
whose block never appeared in the relay, without any penalty.

### 2.c Staking attestation of parent data

Stakers would sign parent tips in their checkpoint votes. **Not adopted:**

- every voter would need DGB, LTC, DOGE and Quantus nodes, which contradicts the light-voter,
  "offline is never an offence" design;
- a 2/3 stake majority could attest a fake tip, and nothing could slash it;
- mining liveness would be coupled to stake liveness;
- stakers would effectively approve what miners may mine on.

### 2.d Other options

- **(d1) Parent-header relay in z0 blocks: the recommended core** (section 3).
  - z0 bodies carry a parent-header section, committed in the body root like the stake section.
  - Every node validates linkage, PoW, difficulty and time.
  - Per chain the relay keeps a header tree, and the best branch is the one with the most
    verified work.
  - Anyone may relay. A pool relays what its own seals need.
  - Faking the relay means producing headers at the chain's real difficulty and out-weighing
    the real chain, which is a 51% attack on that chain.
- **(d2) Seals must be full parent blocks.** Not adopted. It caps z0's cadence by the merged
  share of the parent: with 10% of Litecoin, one Scrypt z0 block per 1,500 s instead of 180 s.
  It also contradicts "shares are fine".
- **(d3) Compact proofs (NiPoPoW/FlyClient).** A later optimisation for the Quantus and DOGE
  relays only, if their size matters.
- **(d4) Checkpoints finalize the relay: adopted.**
  - The relayed headers inside finalized z0 history are final too.
  - Nodes may prune them below the final checkpoint, keeping one hash per chain per checkpoint.
  - New nodes may skip re-validating them there.
  - Stakers attest nothing about parents.
- **(d5) Treasury reconciliation:** adopted as the dashboard, not as enforcement.
- **(d6) Trusted oracle or signed tip feed:** rejected. It is a signer.

### 2.e Comparison

| | (a) plain SPV | (a)+(d1) relay (recommended) | (b) deferred proof | (c) staking | (d2) full blocks |
|---|---|---|---|---|---|
| Consensus complexity | header rules + a non-deterministic rule | header rules per chain + relay section | relay + pending-reward ledger | high, new duty | small |
| Node cost | parent P2P per chain | ~3.4 MB/day in blocks, prunable | same as relay | heavy for voters | none |
| Adding a chain | consensus change | registry entry, activation height | same | same | same |
| Chain stalls/reorgs | nodes disagree near the tip | deterministic; health rule | forfeits honest work | depends on voters | z0 family stalls |
| Covers shares | yes | yes | no | yes | n/a |
| Permissionless | yes | yes | yes | weakened | yes |

### 2.f Relay cost per chain

| Chain | Interval | Relayed per header | Headers/day | Per day | Per year |
|---|---|---|---|---|---|
| DigiByte (all 5 algos; serves SHA256d and Scrypt) | 15 s **[verify]** | 80 B | 5,760 | 461 KB | 168 MB |
| Litecoin | 150 s | 80 B | 576 | 46 KB | 17 MB |
| Dogecoin (with AuxPoW) | 60 s | ~0.8 KB **[measure]** | 1,440 | ~1.15 MB | ~420 MB |
| eCash | 600 s | 80 B | 144 | 11.5 KB | 4.2 MB |
| BC2 (when used) | 600 s **[verify]** | 80 B | 144 | 11.5 KB | 4.2 MB |
| Quantus | 12 s | ~230 B | 7,200 | 1.66 MB | 605 MB |
| Quantus difficulty proofs | one per ~100 headers + one per seal | ~1-2 KB **[measure]** | ~550 | ~0.8 MB | ~300 MB |
| **Total (all chains active)** | | | | **~4.1 MB** | **~1.5 GB** |
| **Typical (DGB, LTC, DOGE, QTC)** | | | | **~3.4 MB** | **~1.2 GB** |

Notes:

- **Lazy relay:** a chain nobody uses gets no headers.
- **Pruning (d4):** a pruned node keeps about two weeks, roughly 50 MB.
- **CPU:**
  - scrypt is about 1 ms per header (LTC, the DGB-scrypt lane, DOGE parent headers), roughly
    3,300 headers/day;
  - Poseidon2 is under 1 ms per Quantus header **[measure]**;
  - the other DGB algos are cheap **[measure Odocrypt]**;
  - in total, a few seconds of CPU per day.
- **For comparison:** today's seals are about 0.4 MB/day.

---

## 3. Recommendation: anchor sets and the approved chains registry

### 3.1 Recommendation

- **Mechanism:** adopt (a) made deterministic by **(d1) relay**, plus **(d4) checkpoint
  pruning**.
- **Rewards:** z0 rewards depend only on block validity, never on parent blocks being found or
  confirmed.
- **Anchors:** each family has an **anchor set** in consensus, and a seal must anchor to at least
  one chain of it.
- **Children:** everything else stays pool-side.

### 3.2 The registry (consensus data)

The registry is part of the network parameters (`WorkParams`), compiled into each network profile
(`mainnet-plan.md`). It has one entry per approved chain:

```text
AnchorChain {
  id:               u8          // index used in seals
  name, ticker
  families:         [Sha256dAuxPow | ScryptAuxPow | QuantusQpow]  // DGB serves two families
  positions:        Parent | CoChild { aux_chain_id }             // DOGE: CoChild(0x62)
  activation:       z0 height from which seals may use it
  deactivation:     Option<z0 height>                             // soft fork
  header_format:    Bitcoin80 | DgbMultiAlgo | DogeAuxPow | QuantusSubstrate
  algo_for_family:  e.g. DGB: Sha256dAuxPow -> SHA256D, ScryptAuxPow -> SCRYPT
  pow_verify:       all algos of the chain (see 3.4)
  difficulty_rule:  LitecoinRetarget | DgbMultiShield | DogeDigiShield | EcashAsert
                    | BitcoinRetarget | QuantusStorageProof
  relay_checkpoint: { hash, height, cumulative_work, difficulty state }
  freshness_n:      blocks behind the relayed best tip
  health: {
    max_tip_age:    seconds (anchor time vs z0 header time)
    min_difficulty: floor, e.g. 1/16 of the checkpoint difficulty
  }
  max_headers_per_block
  treasury: {
    script:         scriptPubKey | Quantus rewards preimage
    share_ppm:      1_000_000 (SOAP) | reduced { marker_script, marker_min_ppm, treasury_ppm }
    subsidy:        schedule(height) -> minimum treasury amount
  }
}
```

Proposed initial anchor sets. Windows are tuned in the dev.

| Family | Chain | Position | Difficulty | N | Health | Treasury |
|---|---|---|---|---|---|---|
| SHA256d | DigiByte (SHA256d algo) | Parent | MultiShield **[verify]** | 20 (~5 min) | tip <= 2 h; floor | project P2WPKH, 100% |
| SHA256d | ~~eCash~~ (dropped by the project lead; possible later entry) | Parent | ASERT | 2 | tip <= 6 h | P2SH, 58% reduced |
| SHA256d | BC2 (later, after verification) | Parent | **[verify]** | 2 | tip <= 6 h | **[verify]** |
| Scrypt | Litecoin (registry id 4, 2026-12-07) | Parent | retarget (2016 blocks, 3.5 days, powLimit `1e0fffff`, Litecoin look-back and shift) | 3 (~7.5 min) | tip <= 2 h | project P2WPKH, 100%, subsidy floor 50 LTC halving every 840,000 |
| Scrypt | DigiByte (Scrypt algo) | Parent | MultiShield **[verify]** | 20 | tip <= 2 h | project P2WPKH, 100% |
| Scrypt | Dogecoin | Parent or CoChild (chain id 0x62) | DigiShield **[verify]** | 5 (~5 min) | tip <= 2 h | project P2PKH, 100% of the DOGE coinbase |
| QPoW | Quantus | Parent | storage proof | 25 (~5 min) | tip <= 2 h | project account (rewards preimage's wormhole address), 100% |

### 3.3 Seal format and validity rules

Each seal gains an **anchor list** (one or more entries):

```text
AnchorProof::Parent  { chain_id_in_registry }
     // the anchor is the seal's own parent header (AuxPoW) or Quantus header
AnchorProof::CoChild { chain_id_in_registry,
     child_header:   [u8; 80],             // e.g. the DOGE block header
     chain_index:    u32,                  // its slot in the SAME merged-mining tree
     chain_branch:   Vec<[u8; 32]>,        // path from the child block hash to the tree root
     child_coinbase: bytes,                // the child block's coinbase (treasury check)
     coinbase_branch: Vec<[u8; 32]> }      // coinbase -> child_header merkle root
```

Rules added to `Chain::submit_full` after the existing seal and work checks:

- **R1 Registry.** Each anchor names an active registry entry that lists this family and the
  position used, and no chain is named twice. A SHA256d or Scrypt seal with anchors names
  exactly one `Parent`; a co-child alone is refused (`NoParent`). Every declared anchor must
  pass R3-R5.
- **R2 Relay section.** Every relayed header:
  - links to that chain's relay tree or its checkpoint;
  - passes PoW at the difficulty its rule requires (DOGE: its AuxPoW);
  - meets the time rules (median time past; a future limit measured against the z0 header
    time);
  - stays within `max_headers_per_block`;
  - lies inside the relay window (R2w): less than 2,880 blocks below the highest header
    relayed for its chain in this z0 branch, and less than 2,880 above the best tip.
  The best branch is the one with the most verified work. Ties go to the branch relayed first.
- **R3 Fresh and healthy anchor.**
  - The anchor is on the best relayed branch, at most `freshness_n` blocks below its tip.
  - The anchor's time is within `max_tip_age` of the z0 header time.
  - The required difficulty at the anchor is at least `min_difficulty`.
  - A seal may relay its own missing headers in the same block.
- **R4 Real template fields.**
  - **Parent position:** the parent header's `bits` equal the rule's required bits for
    (anchor, algo). DGB: the version's algo field matches the family's algo. Quantus: the seal
    carries a `CurrentDifficulty` storage proof against the anchor's `state_root`, and
    `number = anchor + 1`.
  - **CoChild position:** the child header's `bits` are the required bits, and its version
    carries the child's chain id and AuxPoW flag **[verify Dogecoin's version rules]**. Its
    hash sits at the slot Namecoin's `expected_chain_index(nonce, 0x62, depth)` gives, under the
    **same tree root** the parent coinbase commits to (the same root, nonce and size as z0's own
    slot, already checked by `AuxPow::check_with`). The z0 slot and the child slot must differ.
- **R5 Treasury per anchor.**
  - **Parent position:** the parent coinbase pays the entry's treasury script at least its share
    and at least the subsidy at `anchor height + 1`. The BIP34 height must equal
    `anchor height + 1`.
  - **CoChild position:** the child coinbase, merkle-bound to `child_header` by
    `coinbase_branch`, pays the child entry's treasury script in the same way. Its BIP34 height
    must equal the child anchor height + 1.
  - With anchoring on, the parent is always a registry chain, so its own R5 replaces the
    network-wide parent-coinbase rule. That rule still applies to seals without anchors: dev
    networks with anchoring off, and blocks below `required_from`.

**Why R4 needs exact bits.** If a miner could declare a harder or easier difficulty, it could
mine "real-looking" headers that no real node would accept. With exact bits, the work is valid
work for that chain at that tip, and a parent-grade hash is a valid block, whether or not the
pool publishes it.

### 3.4 DigiByte needs all five algorithms verified

Without settlement, freshness must be sound at once. DGB's `prev_hash` is the previous block of
**any** algorithm. If z0 verified only SHA256d and Scrypt, an attacker could append free,
unverified Skein, Qubit or Odocrypt headers on top of the real tip and anchor seals to them
indefinitely, without mining DGB.

So a DGB entry requires PoW verification of all five algorithms (open question Q4). Until all
five exist (dev only), a stopgap applies: an anchor may sit at most 1 unverified header above the
last verified header. This is a known gap and must not ship to mainnet.

### 3.5 The Scrypt lane: LTC, DGB-scrypt or DOGE anchors

| Pool runs | Seal anchors | Notes |
|---|---|---|
| LTC + z0 | Parent: LTC | the LTC coinbase pays the LTC treasury |
| LTC + DOGE + z0 | Parent: LTC + CoChild: DOGE | both coinbases pay their own treasury; DOGE kept as a plain pool-side child is not a z0 anchor |
| DOGE + z0 (no LTC) | Parent: DOGE | a DOGE block mined directly as the parent pays the DOGE treasury; a co-child under a synthetic parent is refused since 2026-12-07 |
| DGB + z0 (scrypt algo) | Parent: DGB | shares the DGB node and relay with the SHA256d lane |
| DGB + DOGE + z0 | Parent: DGB + CoChild: DOGE | DOGE accepts a DGB-scrypt parent header (confirmed below) |

The parent is the pool's choice; none of the three is required.

**Does Dogecoin accept a DGB-scrypt parent?** Yes. Dogecoin's `CAuxPow::check`
(`dogecoin/src/auxpow.cpp`, master, read 2026-11-30) has exactly one restriction on the parent:

```cpp
if (params.fStrictChainId && parentBlock.GetChainId () == nChainId)
    return error("Aux POW parent has our chain ID");
```

- It also checks the merkle inclusion of the coinbase. The parent's scrypt PoW is checked
  against the DOGE target during validation.
- There is no whitelist of parent chains and no other version check.
- A DGB header's version is BIP9 bits plus the algo field, so its chain id (`version >> 16`) is
  never 0x62.
- So any scrypt header with enough work is accepted, including DGB-scrypt, Litecoin, or a
  synthetic header.

**How a DOGE-anchored pool gets the DOGE coinbase.** `createauxblock <address>` returns only the
block hash. To put the DOGE coinbase and branch into the seal, the pool instead:

1. builds the DOGE block itself from Dogecoin's `getblocktemplate`, with a coinbase paying the
   treasury DOGE script;
2. computes the hash with the AuxPoW version bits;
3. submits the found block through `submitblock` with the AuxPoW attached.

All of this is **[verify]**: Dogecoin Core's `getblocktemplate` and `submitblock` support for
AuxPoW blocks. If `submitblock` refuses, the fallback is `createauxblock` plus the
`getblocktemplate` coinbase reproduced byte-for-byte, which is fragile. Stock nodes only, either
way.

### 3.6 Scrypt parent: Litecoin or DigiByte-scrypt? (with revenue numbers)

**Sources and date.**

- Network data: whattomine `asic.json`, snapshot 2026-11-30 10:05 UTC (unix 1796033104):
  difficulty, estimated network hashrate, block time, block reward and BTC exchange rate per
  coin.
- USD prices: the CoinGecko `simple/price` API at the same minute: BTC $59,256, LTC $43.27,
  DOGE $0.057784, DGB $0.00252568, XEC $0.00000502.
- The whattomine BTC rates times the BTC price match the CoinGecko prices to within 1%.

**Method.**

- Expected blocks/day = `H / network hashrate x 86,400 / block time`.
- USD/day = blocks/day x reward x price.
- Fees are left out; they are small next to the subsidy on all three chains.
- The network hashrate is whattomine's estimate from difficulty. Check: LTC
  `89,776,095 x 2^32 / 151 s ~ 2.55 PH/s` matches.

Input data:

| Chain | Block time | Reward | Price | USD per block | Network hashrate |
|---|---|---|---|---|---|
| Litecoin | 151 s | 6.25 LTC | $43.27 | $270.44 | 2.55 PH/s |
| Dogecoin | 62 s | 10,000 DOGE | $0.057784 | $577.84 | 1.57 PH/s |
| DigiByte (Scrypt algo) | 75 s | 245.16 DGB | $0.0025257 | $0.62 | 13.3 TH/s |

**Expected blocks per day:**

| Scrypt hashrate | LTC | DOGE | DGB-scrypt |
|---|---|---|---|
| 1 GH/s | 0.00022 (one per ~12 years) | 0.00089 (one per ~3 years) | 0.086 (one per ~12 days) |
| 10 GH/s | 0.0022 (one per ~1.2 years) | 0.0089 (one per ~16 weeks) | 0.86 |
| 100 GH/s | 0.022 (one per ~6 weeks) | 0.089 (one per ~11 days) | 8.6 |
| 1 TH/s | 0.22 (one per ~4.5 days) | 0.89 | 86 |

**Expected USD per day** (the parent's coinbase goes 100% to the treasury under SOAP; DOGE as
noted):

| Scrypt hashrate | LTC alone | DGB alone | DOGE alone | **LTC + DOGE** | **DGB + DOGE** |
|---|---|---|---|---|---|
| 1 GH/s | $0.061 | $0.054 | $0.51 | **$0.57** | **$0.57** |
| 10 GH/s | $0.61 | $0.54 | $5.13 | **$5.73** | **$5.66** |
| 100 GH/s | $6.06 | $5.35 | $51.25 | **$57.31** | **$56.61** |
| 1 TH/s | $60.60 | $53.55 | $512.50 | **$573.10** | **$566.05** |

**Small Scrypt merged-mining children** (same data and method; USD per GH/s per day):

| Child | USD per GH/s per day | Notes |
|---|---|---|
| Pepecoin (PEP) | $0.00067 | AuxPoW, 10,000 PEP per 62 s block **[verify chain id]** |
| Dingocoin (DINGO) | $0.000086 | AuxPoW **[verify chain id]** |
| Luckycoin (LKY) | $0.000036 | AuxPoW **[verify chain id]** |
| Catcoin (CAT) | $0.051 | comparable to DGB, but **not known to support AuxPoW [verify]**; if not, it cannot be a child |
| Quai (Scrypt) | n/a | not a standard Namecoin-style AuxPoW child; excluded |

Pepecoin, Dingocoin and Luckycoin together add about **0.14%** to LTC + DOGE. They are worth
adding only because adding a child is a free config change (they need their own nodes).

**What the numbers say.**

1. **Revenue:** LTC + DOGE ($0.573/GH/day) earns **1.2% more** than DGB + DOGE ($0.566). As a
   parent alone, LTC earns **13% more** than DGB-scrypt ($0.0606 vs $0.0535). That is a small
   difference, and it moves with prices. Profit-switching miners keep the two close.
2. **DOGE is 89% of the lane's revenue** in both combinations. If DOGE is only a pool-side child,
   most of the Scrypt revenue is **not** enforced by z0. If DOGE is a **declared co-child anchor**
   (3.5), R5 enforces 100% of the DOGE coinbase to the treasury.
3. **Cadence:** DGB-scrypt makes blocks about 390x more often than LTC at the same hashrate. A
   10 GH/s pool sees about one DGB block per day, against one LTC block per 14 months. That
   smooths treasury inflows but does not raise them.

**Other factors:**

| | Litecoin | DigiByte (Scrypt algo) |
|---|---|---|
| Liquidity for buybacks | market cap ~$3.4B; deep markets | market cap ~$47M; a day's revenue sells easily, larger sales move the price |
| Security of the anchor | 2.55 PH/s, deep reorgs implausible | 13.3 TH/s on its algo, short reorgs more likely |
| DOGE as a child | yes, the standard setup | yes (confirmed in 3.5) |
| Pool node cost | full node ~150-200 GB **[verify]**; MWEB-aware templates (done) | ~50 GB **[verify]**; the same node as the SHA256d lane |
| z0 relay cost | +17 MB/year | nothing extra if DGB is already relayed for SHA256d |
| Pool adoption | every scrypt pool already runs LTC + DOGE | few pools run DGB-scrypt |

**Recommendation.**

- **Litecoin is the default Scrypt parent:** 13% more parent revenue, about 70x the market cap
  for buybacks, about 190x the anchor hashrate, and the setup every scrypt pool already runs.
- **DOGE is declared as a co-child anchor** in the reference pool, so the 89% of revenue it
  brings falls under the consensus treasury rule.
- **DGB-scrypt stays in the anchor set.** A pool that already runs DGB for SHA256d can use it by
  config. The revenue cost is about 1% (with DOGE).

**SHA256d for comparison** (same sources; per PH/s of SHA256d per day):

| Chain | USD per PH/s per day | Treasury share | Treasury USD per PH/s per day |
|---|---|---|---|
| DGB (SHA256d algo) | $21.42 | 100% | **$21.42** |
| eCash | $27.15 | 58% | $15.75 |

DGB therefore brings the treasury about **36% more** per hash. eCash pays more in total, but 42%
of it goes to eCash's own miner fund and stakers. Both are in the SHA256d anchor set; DGB is the
recommended default.

### 3.7 Behaviour when a chain stalls or reorganises

| Event | Effect |
|---|---|
| A chain stalls | Seals anchor on its last tip until `max_tip_age` passes, then R3 fails. Pools switch to another chain of the anchor set by config (Scrypt: LTC <-> DGB <-> DOGE). If a whole family has no healthy chain, that family pauses, the other families keep z0 live, and ASERT liveness lets the family restart later. |
| A chain's difficulty collapses (an abandoned or dying chain) | It falls below `min_difficulty`. It stops counting as healthy, and seals can no longer use it. |
| Short reorg (< N) | Normal. Seals anchored on the losing tip are still valid z0 blocks, because z0 does not depend on parent blocks winning. |
| Deep reorg or a 51% attack on the chain | The attacker's branch becomes best in the relay only with real majority work, which is real mining of that chain. z0 is never reorganised by parent events. |
| A chain hard-forks (header or PoW change) | Its relay fails R2. A z0 release updates the entry at an activation height. |
| Fake relay branch | Needs real-difficulty PoW for every header, and must out-weigh the real chain to be best. |

### 3.8 Which parts can never change without a consensus change

| Consensus (release with an activation height) | Pool-side (config only) |
|---|---|
| The proof families and their work functions | Which anchor-set chain a pool uses (DGB / XEC / BC2; LTC / DGB-scrypt / DOGE) |
| **Adding** a chain to an anchor set (hard fork) | Children: which, how many, enabled or disabled |
| **Removing** or deactivating one (soft fork) | Declaring an optional extra anchor (e.g. DOGE next to LTC) |
| Header format, difficulty rule, N, health limits per chain | Tree size, slot nonce, child order and priority |
| Treasury scripts, shares, subsidy schedules, Quantus preimage | Child treasury addresses (pool policy) |
| z0 aux chain id (`0x7A30`), commitment format, CoChild proof format | Payout scheme, vardiff, Stratum, submission, accounting, dashboard |
| Following a chain's own hard fork | Parent and child node software versions |

**Children: the recommended split.** The project lead left this open. Keep **children entirely
pool-side** (no consensus child list) and put only **anchor chains** in consensus. This is the
simplest option that keeps adding a child free of forks:

- z0 consensus only ever verifies z0's own slot, plus the slot of a **declared** CoChild anchor.
- A chain like Dogecoin can be both: an anchor when declared, a plain child when not.

### 3.9 Registry hygiene

- **Register candidates early.** All likely chains (DGB for both lanes, XEC, LTC, DOGE, QTC; BC2
  once verified) are registered at genesis, so later switching needs no fork.
- **Lazy relay.** An unused chain gets no headers. When a pool starts using it, the pool relays
  from its last relayed header, or the checkpoint, at up to `max_headers_per_block` per block.
- **Checkpoint refresh.** Releases may refresh relay checkpoints as a non-forking data update
  (descended from the old checkpoint), which only shortens catch-up.

---

## 4. Treasury revenue with real anchors

### 4.1 What is guaranteed

For every valid z0 block, the work was done on a real, healthy, recent tip of an approved chain,
with that chain's real difficulty, in a template whose anchor coinbase pays the treasury at least
the registered share and the subsidy. So whenever that work finds a block of the anchor chain
**and the pool publishes it**, the treasury is paid on the real chain.

In expectation, treasury revenue per anchor chain = **f x that chain's block reward rate**, where
f is the z0-committing fraction of its hashrate. The fraction of z0 seals that are also anchor
blocks is `min(1, f x 180 s / interval)`:

| Chain | f = 5% | f = 20% |
|---|---|---|
| Quantus (12 s) | 75% | 100% |
| DGB SHA256d or Scrypt lane (~75 s) | 12% | 48% |
| Dogecoin (60 s) | 15% | 60% |
| Litecoin (150 s) | 6% | 24% |

### 4.2 What is not guaranteed, stated plainly

- **Publication.** By design, z0 rewards do not depend on whether found anchor blocks are
  published or win their race. A pool *can* withhold a found parent block and lose nothing in
  z0. It also gains nothing: under SOAP the block would have paid the treasury, not the pool.
  Withholding is griefing, not profit. It is not penalised in consensus; it is made visible
  (4.3).
- **Hashrate outside z0.** Mining the anchor chain without z0 pays no treasury.
- **Fees.** z0 cannot see the full parent block. A pool leaving fees unclaimed costs the treasury
  those fees. The subsidy floor caps the loss there.
- **Orphans.** An orphaned anchor block pays nothing. That is ordinary mining variance.

### 4.3 Withholding monitor (transparency, no penalty)

Because exact bits are enforced (R4), "this seal is parent-grade" is a fact every node can
compute. z0d reports, per chain and per day:

- parent-grade seals;
- how many of their blocks appeared in the relayed best chain within D blocks;
- the expected count from the orphan rate.

A persistent gap means someone is withholding. The dashboard shows it per chain. It cannot name
a private miner, but it reveals the scale.

### 4.4 Per-chain coinbase facts

| Chain | Coinbase rules | Maturity | Treasury script |
|---|---|---|---|
| DigiByte | BIP34; SegWit witness commitment output (0 value) **[verify]**; no known mandatory dev fund, so 100% **[verify]**. The commitment, height and extranonce fit the 100-byte scriptSig. | 100 blocks **[verify]** | P2SH multisig |
| Litecoin | BIP34; witness commitment (0 value). The MWEB HogEx is the last transaction, not the coinbase, so the check is unaffected. MWEB fees reach the miner through the coinbase value **[verify]**. | 100 blocks (~4 h) | P2SH multisig |
| Dogecoin | BIP34; legacy transactions; the coinbase is now checked through the CoChild proof | 240 blocks after the early era **[verify]** | P2SH multisig |
| eCash | BIP34; miner fund 32% and staking 10% are mandatory, so the treasury gets 58%, applied **only** to eCash anchors (this closes the eCash-rate gap) | 100 blocks | P2SH (no SegWit on eCash, so not P2WSH) |
| BC2 | **[verify]** | **[verify]** | **[verify]** |
| Quantus | the runtime mints the whole reward and fees to the wormhole address of the rewards preimage; no under-claiming is possible | **[verify any lock]** | rewards preimage; inner secret offline; spends need Quantus's wormhole proof **[verify the procedure]** |

**Treasury keys.**

- Use one registry script field per chain, with separate 2-of-3 key sets on offline machines per
  chain (open question Q8).
- Replay is not a concern: the chains have disjoint UTXOs, and eCash signs with FORKID.
- These keys are ECDSA, not post-quantum, which is unavoidable on these chains. Sweep promptly.

### 4.5 Children: revenue is not enforced

A **plain child** is any chain merged-mined in the tree but not declared as an anchor: Dogecoin
next to LTC, Namecoin, Unobtanium and so on.

- Its coinbase is built by its own node, and z0 never sees it.
- **Its revenue cannot be enforced by z0 consensus, and this design does not try.** A pool may
  pay child rewards to the treasury, to itself or to its miners.
- The reference pool's policy is the treasury's published child addresses.

What makes child revenue visible:

- **Pool accounting:** every child block is logged with chain, height, hash, coinbase value,
  payee, submit result and inclusion status (5.4).
- **Public dashboard:** an open-source indexer re-checks every logged child block on its chain.
- **Published treasury addresses:** anyone can total the receipts directly on each child chain,
  whatever any pool claims.

The one exception: when a pool **declares** DOGE as an anchor (3.5), R5 enforces the DOGE
coinbase like a parent's.

---

## 5. Modular pool architecture

### 5.1 FORGE lessons, applied

| Lesson | Applied as |
|---|---|
| Do not hard-code the tree or child list in consensus | Consensus checks z0's slot and declared anchors only; children are config |
| Submit independently to each chain, with failure isolation | One submission task, bounded queue, timeout and circuit breaker per chain |
| Verify PoW locally before accounting | Every share is re-hashed locally; every z0 seal passes z0's own `check_with`, anchor and treasury checks locally before submission |
| Keep native payouts separate from external revenue | `shares.jsonl` (z0 payouts) and `revenue.jsonl` (parent and child treasury revenue), never mixed |
| Protect against duplicate and stale shares | Per-job duplicate sets; stale by job id after a clean job; per-chain found sets |
| No signer-approved templates | Each pool builds templates from its own z0d and chain nodes; the registry is public consensus data |

### 5.2 Adapters and lane config

A **lane** is one pool process for one family. It has one z0 side, a **primary anchor adapter**,
optional extra anchors (e.g. DOGE as a CoChild) and plain children.

```text
trait ChainAdapter {                         // DGB, XEC, BC2, LTC, DOGE, QTC, NMC, ...
    fn registry_id() -> Option<u8>;          // Some for anchor-set chains
    fn template() -> ChainTemplate;          // getblocktemplate / createauxblock / Quantus job
    fn submit(block) -> SubmitResult;
    fn headers_since(hash, max) -> Vec<RelayHeader>;   // anchors only: relay feed for z0d
    fn difficulty_proof(anchor) -> Option<Proof>;      // QTC: state_getReadProof
    fn included(hash) -> InclusionStatus;              // orphan tracking
}
```

Lane config (JSON; command-line flags stay as overrides):

```json
{
  "lane": "scrypt",
  "stratum": { "listen": "0.0.0.0:3334", "vardiff": { "target_secs": 10 } },
  "z0": { "rpc": "http://127.0.0.1:9930", "token_file": "z0-data/rpc-token", "payout": "z0..." },
  "anchors": [
    { "adapter": "ltc",  "position": "parent",  "rpc": "http://127.0.0.1:9332", "cookie": "~/.litecoin/.cookie" },
    { "adapter": "doge", "position": "cochild", "rpc": "http://127.0.0.1:22555", "cookie": "~/.dogecoin/.cookie",
      "enabled": true }
  ],
  "children": [
    { "adapter": "auxpow-rpc", "name": "example-scrypt-child", "chain_id": "<id>", "enabled": false,
      "reward_address": "<treasury address>", "priority": 10, "work_ttl_secs": 120, "submit_timeout_secs": 10 }
  ],
  "tree": { "max_depth": 6 },
  "accounting": { "dir": "pool-data", "dashboard_listen": "127.0.0.1:8080" }
}
```

- **Anchor treasury values** come from z0d's registry (`getinfo`), never from config. A lane
  whose anchors are not active registry chains of its family refuses to start.
- **Switching parent** means editing `anchors`, e.g. `"adapter": "dgb", "algo": "scrypt"`.
  A DOGE-only pool mines Dogecoin as its parent (`"adapter": "doge"` in the parent position);
  a co-child under a synthetic parent is refused since 2026-12-07.
- **Children** are added or removed by editing the config and sending `SIGHUP`.

**Dynamic tree** (extends `auxchild::build_tree`):

- **Entries:** z0 `(0x7A30, commitment)` first, then CoChild anchors, then enabled children with
  fresh work.
- **Config-time checks:** duplicate chain ids and any chain using `0x7A30` are refused.
- **Slot collisions** are solved by the existing nonce search at the smallest depth that fits, up
  to `max_depth`. Today's fixed `MAX_DEPTH = 4` becomes configurable, capped at 30.
- **No fit:** the lowest-priority plain children are dropped for that job. z0 and declared
  anchors are never dropped.
- Each job keeps its own tree. The seal's CoChild proof uses that job's slot and branch.

### 5.3 Shares, submission and orphans

**Share path (in memory, never waits on the network):**

1. Find the job; an unknown job is **stale**.
2. Check extranonce, ntime and version mask.
3. Per-job **duplicate** check.
4. Hash once and compare the result against the share, parent, z0, anchor and child targets.
5. For each target met, build and **locally verify** that chain's block or proof, then queue it.
6. Credit the share.

**Submission:**

- One task per chain, each with its own bounded queue, timeout and retries.
- A **circuit breaker** pauses a failing chain after 3 consecutive errors for 60 s.
- Child and anchor failures never block shares, z0 or the other chains.
- If the primary anchor's node fails, the lane falls over to another configured anchor (e.g. LTC
  to DOGE-only) instead of stopping.
- Per-chain found sets mean each block is submitted once.

**Relay feed:**

- Anchor adapters stream new headers to z0d (`submitparentheaders`), and z0d puts them in its
  templates.
- The pool checks that each template's anchor is in z0d's relay before issuing jobs.

**Inclusion and orphans:** every found block goes to `revenue.jsonl` as `submitted`. A tracker
moves it to `confirmed` or `orphaned`, then `mature`, per chain.

### 5.4 Accounting, buyback and burn

- **`shares.jsonl` (native):** share weights. It is the only input to z0 payouts (PPLNS over z0
  rewards).
- **`revenue.jsonl` (external):** per found parent, anchor or child block, with chain, height,
  hash, coinbase total, treasury amount, payee, status history and the z0 block it sealed.

**Treasury pipeline** (treasury holders, not pools):

1. **Watch:** an indexer sums matured outputs to the published treasury scripts and addresses on
   every chain.
2. **Sweep:** move them to cold storage daily.
3. **Buy back:** sell for z0 on public venues, later through atomic swaps (`roadmap.md`). Each
   sale is logged.
4. **Burn:** through a public burn output type (open question Q11).

### 5.5 Public dashboard

The data is served by `z0-revenue-indexer`, which anyone can run:

| Endpoint | Content | Checkable against |
|---|---|---|
| `/anchors` | per chain: z0 seals anchored, parent-grade seals, those that appeared, the withholding gap (4.3) | the z0 chain (relay and seals) |
| `/treasury` | receipts, maturity, sweeps per chain | each chain's public data |
| `/children` | pool-reported child blocks and their on-chain re-check | the child chains |
| `/buybacks`, `/burns` | each sale and burn, with transaction ids | venues and z0 burn outputs |
| `/summary` | daily expected revenue (f x reward rate) vs received | derived |

### 5.6 Mapping onto `pool/`

| Today | Change |
|---|---|
| `sha/ecash.rs` `ParentKind { Ecash, Litecoin }`, `EcashTemplate`, `EcashRpc` | `adapters/{dgb,xec,bc2,ltc}.rs` implementing `ChainAdapter`. Rename `EcashTemplate` -> `ChainTemplate`, `EcashRpc` -> `BitcoinRpc`. DGB: algo selection for templates **[verify: `-algo` or a template parameter]**. |
| `sha/upstream.rs` `EcashSource`, `ParentRpc` | Merged into `ChainAdapter`. Add the `headers_since` relay feed to z0d. |
| `sha/auxchild.rs` `AuxChildSource`, `DogeRpc`, `build_tree` | `adapters/auxpow_rpc.rs` for plain children; `adapters/doge.rs` with the CoChild anchor mode (`getblocktemplate`-built DOGE blocks). `build_tree` with depth, priority and drop rules. One task per chain. |
| `sha/pool.rs` `ShaCore { aux: Option<AuxWork>, aux_found, seen }` | `anchors` + `children: Vec<ChainSlot>`; per-chain found sets; per-job duplicate sets (today's `seen` is unbounded). Seals carry the anchor list. `ShareOutcome` returns a list of `(chain, block)`. |
| `sha/coinbase.rs` `plan_outputs` | Treasury script, share and subsidy from the registry entry of the anchor |
| `z0side.rs` `template_for(family)` | `template_for(family, anchors)`, `submit_parent_headers`, `registry()`, `anchor_stats()` |
| `accounting.rs` (comment "50/50 split"), README ("pool's 50% is paid back") | Split into `shares.jsonl` and `revenue.jsonl`. Fix the stale 50% texts: the rule is 100% SOAP. |
| `core.rs`, `upstream.rs` (QPoW lane) | Quantus adapter: `chain_getHeader` / `chain_subscribeNewHeads` relay feed and a `state_getReadProof` difficulty proof (stock RPCs). The job-header patch stays. |
| `bin/z0_sha_pool.rs` flags | `--config lane.json`; flags become overrides |
| new | `bin/z0_revenue_indexer.rs`; `sha/stub_dgb.rs` (multi-algo stand-in); DOGE stub gains `getblocktemplate`/`submitblock` |

On the z0 side (`project/`):

- **`z0-mining`:**
  - new `registry.rs` and `relay.rs`, with headers and difficulty rules per chain, and Skein,
    Qubit and Odocrypt for DGB;
  - an anchor list in `Seal`;
  - R1-R5 in `chain.rs`;
  - `treasury.rs` per anchor;
  - `parents.rs` gains DGB, DOGE and BC2 profiles.
- **`z0-qpow`:** the Quantus storage-proof verifier.
- **`z0-node`:**
  - a relay section in templates and blocks;
  - the RPCs `submitparentheaders`, `getparentrelay` and `getanchorstats`;
  - optional parent-header gossip;
  - pruning below final checkpoints.
- **No ledger change** is needed, because settlement is not adopted.

---

## 6. Staged plan

### Stage L: dev (regtest and dev chains)

Chains:

- DigiByte regtest, multi-algo **[verify regtest algo selection]**;
- Litecoin regtest;
- Dogecoin regtest;
- eCash regtest (SHA256d lane alternative to DGB);
- Quantus dev chain with the patched node (as `pool/scripts/e2e-real-quantus.sh`);
- Namecoin regtest as a plain child.

Steps:

1. Registry and relay with unit tests per chain: linkage, PoW for all algos, exact difficulty
   (LTC retarget, DGB MultiShield, DOGE DigiShield, eCash ASERT), time rules, best branch, header
   caps, Quantus storage proofs.
2. Anchor proofs and R1-R5.
3. Pool adapters, lane config, dynamic tree and relay feed.
4. Indexer and dashboard.

Tests:

- **Fake anchor:**
  - zero `prev_hash` -> invalid;
  - wrong bits -> invalid;
  - a DGB header with the wrong algo for the family -> invalid;
  - a treasury script of another chain -> invalid;
  - eCash-rate coinbase on a DGB anchor -> invalid.
- **Freshness and health:**
  - an anchor N behind the tip is valid, N+1 is invalid;
  - a tip older than `max_tip_age` -> invalid;
  - difficulty below the floor -> invalid.
- **Scrypt anchor set:**
  - LTC-only, DOGE-only (synthetic parent), LTC+DOGE and DGB-scrypt pools all produce valid z0
    blocks;
  - a DOGE CoChild proof with the wrong slot, a different tree root, a stale DOGE tip, or a DOGE
    coinbase not paying the treasury -> invalid;
  - DOGE accepts the blocks built in DOGE-only and DGB+DOGE modes.
- **Shares are fine:** a seal below the anchor's target is valid and earns the full z0 reward.
  Withholding a parent-grade block leaves the z0 block valid and shows up in the withholding
  monitor.
- **DGB free headers:** with all five algos verified, an unverified Skein header cannot enter the
  relay. With the stopgap, at most 1 unverified header can sit above the anchor.
- **Chain events:**
  - a reorg shorter or longer than N never reorganises z0;
  - a stalled chain stops seals after `max_tip_age`, and the lane falls over to another anchor;
  - a fake relay branch without majority work never becomes best.
- **Switching and activation:**
  - the Scrypt lane moves LTC -> DGB-scrypt -> DOGE-only by config, all in one z0 chain;
  - an entry activated at H is invalid at H-1 and valid at H;
  - deactivation works as a soft fork.
- **Children:**
  - add, remove, enable and disable at runtime;
  - chain-id collisions are refused at config;
  - slot collisions are resolved by the nonce search;
  - depth grows as needed, and lowest-priority children are dropped when nothing fits.
- **Isolation:** kill or hang a child node or the DOGE anchor node -> shares and the other chains
  are unaffected, and the breaker opens and closes.
- **Duplicate/stale:** handled, with bounded memory over 24 h.
- **Accounting:** the two ledgers never mix. The indexer reproduces the anchor numbers from chain
  data alone.
- **Determinism:** a node syncing a day later reaches the same `state_digest`, including relay
  state.

**Acceptance:**

- all tests pass;
- 72 h of continuous mining on all three families with at least one plain child;
- zero honest-share rejections apart from stale shares;
- relay size and CPU within 2x of table 2.f.

### Stage T: `z0-test` on public testnets

- **Chains:** DigiByte, eCash, Litecoin and Dogecoin testnets; a public Quantus test network **[verify
  which]**; Namecoin testnet as a plain child.
- **Treasury values:** the project's testnet values go into the registry.
- **Duration:** at least 4 weeks.
- **External operator:** at least one runs a lane from public instructions only.
- **Switching:** deliberate parent switches by config (LTC -> DGB-scrypt, DOGE-only).
- **Faults:** injected node restarts and outages.
- **Fake miner:** the team attempts fake-anchor mining.

**Acceptance:**

- no fake-anchor block is accepted;
- no z0 reorg is caused by a parent event;
- the external operator needed nothing from the team;
- treasury receipts from an independent address scan equal the dashboard's figures;
- the withholding monitor's figures are explained;
- relay storage stays within the table 2.f estimates.

### Stage M: mainnet

- Anchoring is active from genesis. There is no unanchored period.
- **Registry:**
  - SHA256d: DGB and XEC; Scrypt: LTC, DGB-scrypt and DOGE (CoChild); QPoW: QTC;
  - BC2 later by activation height, once verified.
- Relay checkpoints are taken from mainnet headers at release-candidate time.
- Real treasury scripts and preimage (`mainnet-plan.md` section 2.1).
- The dashboard is public from day one.

**Gates:**

- stage T accepted;
- external audit of `relay.rs`, `registry.rs`, the anchor proofs and the DGB algorithm
  implementations;
- every **[verify]** in this document checked from source, with commit ids recorded in
  `parent-chains.md`.

---

## 7. Open questions, each with a recommended answer

**Q1. Header anchoring via relay as the consensus mechanism, with no reward dependence on parent
blocks?**
*Recommended: yes* (the project's refinement). Deterministic, permissionless, and it covers shares.

**Q2. Scrypt default parent: Litecoin or DigiByte-scrypt?**
*Recommended: Litecoin by default.* The numbers from 2026-11-30 (3.6):
- LTC earns 13% more than DGB-scrypt as a parent;
- with DOGE as the child, LTC + DOGE earns only 1.2% more than DGB + DOGE ($573 vs $566 per
  TH/s per day);
- LTC also wins on liquidity, security and existing pools.
Register DGB-scrypt and DOGE too, so the lane can switch by config.

**Q3. Should the DOGE co-child anchor also enforce the DOGE coinbase to the treasury?**
*Recommended: yes. The reference pool also declares DOGE as an anchor next to LTC.* DOGE is
about 89% of Scrypt-lane revenue, and only a declared anchor brings it under the consensus
treasury rule. As an undeclared plain child, DOGE stays pool-side and unenforced, and other pools
may choose that.

**Q4. DigiByte: verify all five algorithms in consensus?**
*Recommended: yes, before mainnet.* Without it, free unverified headers make DGB anchors fakeable
(3.4). The cost is the Skein, Qubit and Odocrypt implementations plus their audit.

**Q5. Which chains are registered at genesis?**
*Recommended:* SHA256d: DGB and XEC (decision: a pool runs DGB + z0 or XEC + z0). DGB is
the default, bringing the treasury about 36% more per hash (3.6). Scrypt: LTC, DGB-scrypt and
DOGE. QPoW: QTC. BC2 comes later by activation height. Every switch among registered chains is
fork-free.

**Q6. Windows and health limits?**
*Recommended: table 3.2* (N: DGB 20, LTC 3, DOGE 5, QTC 25, XEC/BC2 2; tip age 2 h, or 6 h for
10-minute chains; difficulty floor 1/16 of the checkpoint). Tune in the dev.

**Q7. Penalise withholding of found anchor blocks?**
*Recommended: no.* It is unprofitable under SOAP, it cannot be told apart from honest orphans,
and the project lead does not want rewards tied to parent outcomes. Publish the withholding monitor
instead (4.3).

**Q8. One treasury script for all Bitcoin-format chains, or one per chain?**
*Recommended: one per chain,* each a P2SH 2-of-3 on offline machines. Use P2SH, not P2WSH,
because of eCash.

**Q9. Subsidy floor for the treasury output?**
*Recommended: yes* (R5). It closes under-claiming at no cost to honest pools.

**Q10. Children: pool-side or consensus-listed?**
*Recommended: pool-side.* Only anchor chains are in consensus. Adding a child never needs a fork.

**Q11. How are buybacks burned on a private chain?**
*Recommended: a public burn output type* (transparent amount, provably unspendable, reported by
the supply RPC). Until then, send buybacks to a treasury note with a published view key.

**Q12. Child revenue policy?**
*Recommended:* state publicly that it is not consensus-enforced. The reference pool pays child
rewards to published treasury addresses and reports them on the dashboard.

**Q13. Quantus difficulty by storage proof?**
*Recommended: yes,* via the stock `state_getReadProof`, once the Quantus trie hasher is confirmed
and reimplemented in `z0-qpow`. No change to Quantus is needed.

**Q14. Prune relayed headers below final checkpoints?**
*Recommended: yes.* Archive nodes keep everything.

**Q15. May third parties propose new anchor chains?**
*Recommended: yes, through the normal release process.* A verified registry entry ships with an
activation height. No key or signer is involved.

---

## 8. Implementation status (dev grade, 2026-11-30)

Code (project 0496aec, 344d968; pool 483ff02): `crates/z0-mining` (`registry.rs`, `relay.rs`, `anchor.rs`, `addr.rs`, `chain.rs`,
`header.rs`), `crates/z0-qpow` (`rewards_account`), `crates/z0-node` (`anchoring.rs`,
`params.rs`, `node.rs`, `rpc.rs`) and the `pool/` repo (`lane.rs`, `sha/auxchild.rs`,
`sha/pool.rs`, `sha/stub_doge_chain.rs`, `z0side.rs`, `accounting.rs`).

### 8.1 What is implemented

- **Off by default.** Without a network.json `anchoring` block nothing changes: every block,
  seal byte and body root is as before.
  - `tests/anchoring_off_replay.rs` replays a 45-block three-family fixture written by the
    pre-anchoring code (side branch and reorg included) with identical header, seal and body
    bytes, ids and outcomes.
  - It also replays a dev store snapshot `blocks.z0` (6,350 blocks of the running
    dev) to the digest the pre-anchoring code gave, when that file is present.
  - A registry whose entries activate above the replayed history changes nothing either, which
    is the upgrade path for a running chain (section 9).
- **Wire format.** The relay section and anchor list travel in the seal bytes, so the ledger body
  format is unchanged:
  - `BlockSeal`, tag 3: inner seal, then `AnchorSection { relay batches, anchors }`. A seal without
    a section is the plain seal, byte for byte.
  - The relay batches and the anchor declarations (kind and chain of each anchor) are bound into
    the header's body root (`body_root_anchored`).
  - The co-child proof contents are bound by the work itself. The DOGE header hash is in the tree
    root the parent coinbase commits to, and the DOGE coinbase is merkle-bound to that header.
- **Registry (3.2)** as consensus data:
  - fields: activation and deactivation heights, header format, difficulty rule, relay
    checkpoint with history, N, maximum tip age, floor target, header cap per block, treasury
    script, share, reduced rate and subsidy floor, BIP34;
  - validated at `Chain::set_anchoring`, which is only allowed before the first block;
  - network.json `anchoring`, with addresses decoded to scripts: Base58Check, Bech32 v0,
    CashAddr, and SS58 for Quantus account ids;
  - `z0_node::anchoring::approved_registry()` holds the project's approved set and treasury
    addresses. Its checkpoints are unset, and a non-dev network refuses unset checkpoints.
- **Relay (R2)** per z0 branch:
  - each relayed header links to the checkpoint or a header already relayed in the same z0 branch;
  - the header's bits are exactly what the chain's rule requires, and its PoW meets them (for
    Dogecoin, its AuxPoW when merge-mined, under Dogecoin's own `CAuxPow::check`). The relay
    encoding of a Dogecoin header is its native serialization with the parent coinbase in
    legacy form, `hashBlock` zero, shortest CompactSize and no trailing bytes; the node's
    header feed re-encodes what a Dogecoin node returns;
  - its time is after the median of 11 and no more than 7,200 s after the z0 header time;
  - per-block cap; the best tip is the one with the most work, first-relayed on ties;
  - the relay window (R2w, constants in `relay.rs`): with `top` the highest height relayed for
    the chain in the branch, a header at height `h` needs `h + 2,880 > top` and
    `h < height(best tip) + 2,880`. A relayed header counts as relayed, and as an anchor,
    while `height + 2,880 >= top`. `freshness_n` must be below 2,880. DigiByte's search for
    the previous block of an algorithm stops 20,000 blocks below the parent;
  - chain-intrinsic results are cached in a shared store; the per-branch view is a layered
    set of hashes with heights. A view keeps one window per chain; at finality the views below
    the final block are released and the store is cut 25,760 blocks below the highest height
    relayed in the final block's view. Both are bounded: under 30 MB for three chains.
- **Difficulty rules:**
  - `Fixed` (regtest);
  - Bitcoin and Litecoin retarget (Litecoin's look-back and 1-bit shift);
  - Dogecoin DigiShield (C++ truncation);
  - aserti3-2d (reusing z0's ASERT, which matches 66 reference cases).
- **Seal rule (R1, R3-R5):**
  - every declared anchor names an active entry with the seal's family and position, no chain
    twice, and a SHA256d or Scrypt seal names exactly one parent (2026-12-07);
  - every declared anchor is fresh (<= N below the relayed best tip), healthy (tip age, floor)
    and has exact bits;
  - parent position: the AuxPoW parent header is a block of the chain, and a Dogecoin parent is a
    plain DOGE block with chain id 0x62;
  - co-child position: the DOGE header has the AuxPoW flag and chain id, sits in its
    `expected_chain_index` slot under the same root, nonce and size as z0's slot, and in a
    different slot;
  - per-anchor treasury: the share of max(coinbase total, subsidy), BIP34 height = anchor + 1,
    and the eCash-style reduced rate only with its marker paid;
  - mandatory from `required_from`. Shares stay valid: nothing asks the seal to meet the anchor
    chain's target.
- **Treasury addresses:** decoded and pinned in tests:
  - DGB P2WPKH and DOGE P2PKH;
  - the Quantus SS58 account id, checked against a block's rewards preimage through the same
    Poseidon rehash as `qp_wormhole::derive_wormhole_address` (`z0_qpow::rewards_account`,
    `anchor::check_quantus_treasury`).
- **Nodes:**
  - RPC `submitparentheaders` (each header is checked against its own chain's rules on
    admission) and `getanchorstate`;
  - `getblocktemplate` takes `anchors` and returns `relay_hex`;
  - templates relay the admitted headers that extend the tip's relay view (lazy relay);
  - the pool of relay headers is pruned on new tips.
- **Pool:**
  - `--config lane.json` (flags override);
  - a dynamic tree: z0, then declared anchors (never dropped), then children by priority; up to
    `max_depth` <= 30; lowest-priority children are dropped when nothing fits;
  - chain-id collisions (duplicates, z0's 0x7A30) are refused at config;
  - one submission task and queue per chain, per-chain found sets, per-job duplicate sets;
  - the Dogecoin co-child anchor adapter: it builds the DOGE block from `getblocktemplate` with a
    coinbase paying the registry script (read from z0d, never from config), relays DOGE headers
    before refreshing work, and submits found DOGE blocks with `submitblock`;
  - a registered parent can be declared (`parent.registry_id`);
  - `revenue.jsonl` is separate from `shares.jsonl`;
  - the stale "50%" texts are fixed (README, `accounting.rs`, the Litecoin profile note): the
    rule is 100% SOAP.
- **Finding:** z0's chain id 0x7A30 and Dogecoin's 0x62 always share a slot in a depth-1 tree,
  because their difference is even. A z0 + DOGE tree has depth >= 2, and the lane config refuses
  `max_depth < 2` with a DOGE anchor.

### 8.2 Stubbed or refused, with TODOs

- **DigiByte (Q4): implemented and verified (2026-11-30, second pass).** See 8.4. Only Groestl,
  inactive since Odo, is refused, so DigiByte checkpoints must be post-Odo (mainnet height
  above 9,112,320).
- **Quantus (Q13): implemented (third pass).** See 8.6.
- **Not built yet:**
  - the withholding monitor and `getanchorstats` (4.3);
  - the revenue indexer and dashboard (5.5);
  - per-chain circuit breakers (each chain already has its own task and queue);
  - header gossip outside blocks;
  - the inclusion and orphan tracker for `revenue.jsonl`.
- **Not verified against real nodes** (none exist locally; downloads were not allowed):
  - Dogecoin Core `getblocktemplate` plus `submitblock` of AuxPoW blocks built by the pool
    (3.5);
  - Dogecoin regtest difficulty (`Fixed` assumed);
  - a regtest end-to-end run with real litecoind, dogecoind or Bitcoin ABC.
  - The end-to-end coverage uses the stand-ins instead (`pool/tests/e2e_doge_anchor.rs`, with the
    real `z0-stratum-cpu` miner). Server A has dogecoind 1.14.9 regtest for the deploy below.

### 8.3 Tests

| Where | What |
|---|---|
| `z0-mining/tests/anchoring.rs` | compact targets; the Dogecoin genesis vector; Litecoin retarget, DigiShield and ASERT rules; the DGB algo field; the DOGE AuxPoW relay round trip; relay rules (duplicate, unknown parent, wrong bits, missing work, MTP, future, cap, unknown chain); per-branch views and most-work forks; fake parents refused (zero prev, fabricated, unrelayed, unworked relay); wrong bits; missing anchor; family mismatch; declaration binding; stale (N valid, N+1 refused); tip age; floor; subsidy floor; BIP34; another chain's script; reduced rate; activation gating; a co-child alone refused (`NoParent`); LTC parent with DOGE co-child and its tamper cases; the LTC coinbase pays the LTC treasury (miners, DOGE or network script refused; subsidy; BIP34; unrelayed parent); unknown, duplicate and double parents; DOGE and LTC freshness windows; DOGE as parent paying the DOGE treasury; both DigiByte lanes paying the DGB treasury; a non-DGB parent declared as DGB refused; Quantus refused; the QPoW dev flag; the Quantus treasury account; registry validation |
| `z0-mining/tests/dgb.rs`, `z0-mining/src/dgb/` | 300 consecutive real DigiByte mainnet headers: every header of all five algorithms meets its own target; MultiShield V4 reproduces 200 real `bits` from 100 history headers; wrong bits and missing work refused; a z0 SHA256d seal anchored on the real DGB tip (exact MultiShield bits), a scrypt-algo parent and wrong bits refused. Upstream Odocrypt vectors, the Skein-512 KAT and FIPS-197's AES round |
| `z0-mining/tests/anchoring_off_replay.rs` | the pre-anchoring fixture replays byte-identically (off, and with a future registry); the dev store snapshot replays to its pinned digest |
| `z0-mining/src/addr.rs` | Base58Check, BIP173, CashAddr, RFC 7693 BLAKE2b and SS58 vectors; the project's addresses |
| `z0-node/src/anchoring.rs`, `z0-node/tests/anchoring.rs` | network.json pins; project scripts; unset checkpoints refused off-dev; header feed with a fake refused; a DOGE co-child alone refused, an LTC-parent block with a DOGE co-child through `getblocktemplate`/`submitblock`; a fabricated DOGE tip refused; an unanchored block refused from `required_from`; replay after restart |
| `z0-mining/tests/ltc_relay.rs` | real Litecoin mainnet headers (MWEB era) relayed across the retarget at 3,223,584 with the registry rule; the exact retarget bits; old bits and a missing period start refused |
| `pool` (unit tests, `tests/e2e_doge_anchor.rs`) | depth-1 collision; tree planning with priority drops; chain-id refusal; DOGE block building and relay bytes; lane config validation; end to end: Litecoin stand-in as registered parent anchor (headers relayed, coinbase to the LTC treasury) plus Dogecoin co-child anchor, with anchors required from height 1; DOGE blocks accepted by the stand-in; DOGE headers relayed into z0 |

## 9. Dev deploy recipe (not applied; servers untouched)

The running dev keeps anchoring OFF. To try anchoring on the dev without a reset, add a registry
whose entries activate at a future height H. All nodes (A and B) must run the new z0d with the
same block **before** H. Until H, blocks are exactly as today (tested).

**Prerequisite (decision):** eCash is not a registry chain (Litecoin is, since 2026-12-07). DigiByte is
implemented (8.4), but the dev has no DigiByte node and the dev SHA256d lane mines eCash, so
that lane would have no anchor after H. The dev block below registers eCash regtest as a
**dev-only** stand-in for the DGB SHA256d anchor until a DigiByte regtest node runs on the dev.
Mainnet and test profiles must not include it.

1. **Checkpoints.** On server A at deploy time, for each anchored chain:
   `dogecoin-cli -regtest getblockheader $(dogecoin-cli -regtest getbestblockhash)` (and the same
   with `bitcoin-cli` for eCash). Take `hash`, `height`, `time`, `bits` and `chainwork`.
2. **Difficulty.** Compare `bits` of a few consecutive blocks. If they are all `207fffff`, use
   `fixed` **[verify Dogecoin regtest]**. Otherwise use `digishield` (DOGE) or `asert` (XEC) with
   the regtest pow limit.
3. **network.json** on A and B, the same block (H = current height + about 1 day, e.g. +1440):

```json
"anchoring": {
  "required_from": H,
  "dev_qpow_unanchored": true,
  "chains": [
    { "id": 2, "name": "Dogecoin", "ticker": "DOGE", "families": ["scrypt"], "parent": true,
      "cochild_aux_chain_id": 98, "activation": H, "format": "doge-auxpow",
      "difficulty": { "rule": "fixed", "bits": "207fffff" },
      "checkpoint": { "hash": "<DOGE tip>", "height": <height>, "time": <time>, "bits": "207fffff", "chainwork": "<chainwork>" },
      "freshness_n": 5, "max_tip_age": 21600, "floor_bits": "207fffff", "max_headers_per_block": 64,
      "treasury": { "script_hex": "<the dev DOGE treasury script>" }, "bip34": true },
    { "id": 100, "name": "eCash regtest (DEV-ONLY stand-in for DGB SHA256d)", "ticker": "XEC",
      "families": ["sha256d"], "parent": true, "activation": H, "format": "bitcoin80-sha256d",
      "difficulty": { "rule": "fixed", "bits": "207fffff" },
      "checkpoint": { "hash": "<XEC tip>", "height": <height>, "time": <time>, "bits": "207fffff", "chainwork": "<chainwork>" },
      "freshness_n": 2, "max_tip_age": 21600, "floor_bits": "207fffff", "max_headers_per_block": 64,
      "treasury": { "script_hex": "a9147a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a87", "share_ppm": 1000000,
        "reduced": { "marker_script_hex": "a914d37c4c809fe9840e7bfa77b86bd47163f6fb6c6087",
                     "marker_min_ppm": 320000, "treasury_ppm": 580000 } }, "bip34": true }
  ]
}
```

   - The DOGE treasury script is the script of the dev DOGE address
     (`/etc/z0/dogecoin-dev-treasury-address`, `dogecoin-cli validateaddress`).
   - Subsidy floors are left out because regtest parents burn through their halvings.
   - The 6 h tip age allows for regtest chains that only advance when the pool finds a block.
   - Checkpoint height and time are the real ones: R5 checks the BIP34 height against them.
4. **Pools.**
   - `z0-scrypt-pool` gets `--config /etc/z0/scrypt-lane.json` with the parent `ltc`
     (`rpc` 127.0.0.1:19443, cookie or credentials) and
     `anchors: [{"adapter": "doge", "position": "cochild", "registry_id": 2, "rpc": "http://127.0.0.1:18555", ...}]`
     and `"tree": {"max_depth": 4}`.
   - This replaces `--doge-rpc`/`--doge-address`: the pool builds DOGE blocks itself, paying the
     registry script.
   - `z0-sha-pool` gets `"parent": {"adapter": "xec", ..., "registry_id": 100}`.
   - Start the pools before H so the relay catches up from the checkpoints (64 headers per block
     per chain).
5. **Check.**
   - `getanchorstate` on A and B shows the same tips.
   - After H, `getblockcount` keeps rising in all three families, and z0d logs show no
     `Anchor(...)` rejections.
   - **Rollback:** a z0d without the block cannot follow blocks after H. Roll back by restoring the
     previous binaries and network.json before H, as for earlier upgrades.

### 9.1 DigiByte regtest on server A (DigiByte Core 9.26.7, `digibyte-regtest.service`)

Server A now runs a real DigiByte regtest node (RPC `127.0.0.1:18777`, user `z0`, password in
`/var/lib/digibyte-regtest/digibyte.conf`). It can replace the eCash stand-in (id 100) as the
SHA256d parent, and can also be the scrypt parent. This is what the DGB adapter and the registry
entry need.

**Checked on the node (2026-12-01, read-only RPCs) and in DigiByte v9.26.7 source
(`src/kernel/chainparams.cpp` `CRegTestParams`, `src/validation.cpp` `IsAlgoActive`):**
- `/DigiByte:9.26.7/`, chain `regtest`, 0 blocks. Genesis
  `4598a0f2b823aaf9e77ee6d5e46f1edb824191dcd48b08437b7cec17e6ae6e26`: version 1 (scrypt),
  time 1519460922, bits `207fffff`, chainwork `...02`.
- **Fixed bits hold.** `fEasyPow` and `fPowNoRetargeting` are set, and the pow limit and every
  algo's initial target are `7fff...ff`, which is compact `207fffff`. The scrypt template asks for
  `bits` `207fffff` (target `7fffff00...`).
- **SHA256d is not active yet.** `getblocktemplate ... sha256d` answers "Algorithm 'sha256d' is
  not currently active". `IsAlgoActive` allows only scrypt below `multiAlgoDiffChangeTarget` =
  100. From height 100, SHA256d, scrypt, Groestl, Skein and Qubit are allowed. From
  `algoSwapChangeTarget` / `OdoHeight` = 600, the set is SHA256d, scrypt, Skein, Qubit and Odo.
  So the SHA256d lane can use this node only once the chain has at least 100 blocks. Mine 100
  scrypt blocks first, or start with the scrypt lane, which works from height 1.
- Do not mine Groestl blocks: the relay refuses Groestl. The regtest Odo shape-change interval
  is 10 days (864000 s), which is the default, so `odo_shapechange_interval` needs no override.
- The scrypt template (height 1) has version `0x20000002` (algo bits `0x0000` = scrypt),
  `coinbasevalue` 7200000000000 (72,000 DGB) and a `default_witness_commitment`, so SegWit is
  active from 0.
- BIP34 is active from height 1, so `bip34: true` is right. Halvings come every 300 blocks, so
  leave out the subsidy floor.
- Not checked: DigiDollar and oracle rules (`DigiDollarHeight` 0 on regtest). Block validation
  looks for an optional oracle bundle. The adapter's proposal pre-check would refuse a template
  that needed more than our coinbase carries, so the lane fails closed and shows it.
- Checkpoint: take it **after** mining the first blocks. Genesis is from 2018, so a chain whose
  only block is genesis can never pass the freshness rule. Use the tip's `getblockheader`
  (height >= 100 for the SHA256d lane), with its `version`.

**Adapter facts (no configuration needed):**
- Algo parameter: the adapter calls `getblocktemplate [{"rules":["segwit"]}, "sha256d"]` on
  the SHA256d lane and `... "scrypt"` on the scrypt lane. It checks the template's algo bits
  (`version & 0x0f00`: SHA256d `0x0200`, scrypt `0x0000`).
- Relay: `getbestblockhash` and `getblockheader <hash> false`, walking back to z0's relayed tip,
  at most 64 headers per z0 block.
- Proposals: BIP23 `getblocktemplate {"mode":"proposal","data":...}`. The candidate must be
  accepted, and the same candidate claiming 1 satoshi more must be refused with `bad-cb-amount`.
  If either check fails, the lane gets no template.
- Treasury: the whole DGB coinbase pays the registry script. The project's address
  `dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9` is
  `0014793a6950cd8b390923dbde45e8d1d01357a764f2`. A P2WPKH script is the same on regtest, so the
  registry uses `script_hex` (network.json `address` accepts only `dgb1` addresses).

**Registry entry (network.json, the same block on A and B, H as in step 3):**

```json
{ "id": 1, "name": "DigiByte regtest", "ticker": "DGB", "families": ["sha256d"], "parent": true,
  "activation": H, "format": "dgb-multialgo",
  "difficulty": { "rule": "fixed", "bits": "207fffff" },
  "checkpoint": { "hash": "<getbestblockhash>", "height": <height>, "time": <time>,
                  "version": <version, decimal>, "bits": "207fffff", "chainwork": "<chainwork>" },
  "freshness_n": 2, "max_tip_age": 21600, "floor_bits": "207fffff", "max_headers_per_block": 64,
  "treasury": { "script_hex": "0014793a6950cd8b390923dbde45e8d1d01357a764f2", "share_ppm": 1000000 },
  "bip34": true }
```

- Families: `["sha256d"]` replaces the eCash stand-in on the SHA256d lane. Use
  `["sha256d", "scrypt"]` only if the scrypt lane also moves from Litecoin to DGB. A DOGE
  co-child works under either scrypt parent.
- Checkpoint: the tip's `getblockheader` once blocks have been mined, not genesis (see
  above). `version` is needed because DigiByte keeps the algo in it. A `fixed` rule needs no
  `history`.
- Leave out the subsidy floor, because regtest burns through its halvings.

**Lane config (`z0-sha-pool --config /etc/z0/sha-lane.json`):**

```json
{ "lane": "sha256d",
  "z0": { "rpc": "http://127.0.0.1:9930", "token_file": "/var/lib/z0d/rpc-token" },
  "parent": { "adapter": "dgb", "rpc": "http://127.0.0.1:18777", "user": "z0", "pass": "<rpcpassword>",
              "registry_id": 1, "proposal_check": true,
              "payout_script_hex": "0014793a6950cd8b390923dbde45e8d1d01357a764f2" },
  "tree": { "max_depth": 4 },
  "accounting": { "dir": "/var/lib/z0-sha-pool" } }
```

- Equivalent flag: `--chain dgb-sha256d` (or `dgb-scrypt` on the scrypt lane, with
  `"lane": "scrypt"` and the DOGE `anchors` entry unchanged).
- `payout_script_hex` is used only if the treasury rule ever leaves a remainder, which it does
  not at a 100% share.
- Start the pool before H so that relayed headers reach z0 from the checkpoint.

### 8.4 DigiByte (implemented, second pass 2026-11-30)

Read from DigiByte-Core/digibyte (master, read-only, 2026-11-30): `src/primitives/block.{h,cpp}`,
`src/crypto/{skein,luffa,cubehash,shavite,simd,echo,odocrypt}.cpp`, `hash{skein,qubit,odo}.h`,
`src/pow.cpp`, `src/chain.cpp`, `src/arith_uint256.cpp`, `src/validation.cpp` (`IsAlgoActive`),
`src/kernel/chainparams.cpp` and `src/test/crypto_tests.cpp`.

- **Algo codes confirmed.** `version & (15 << 8)`: SCRYPT 0, SHA256D 2 << 8, GROESTL 4 << 8,
  SKEIN 6 << 8, QUBIT 8 << 8, ODO 14 << 8. These match the values used before.
- **Work hashes** (`z0_mining::dgb`, ported to Rust from DigiByte's sphlib sources):
  - SHA256d and scrypt;
  - Skein = SHA256(Skein-512);
  - Qubit = Luffa-512, CubeHash-512, SHAvite-3-512, SIMD-512, ECHO-512, truncated to 256 bits;
  - Odo = Odocrypt keyed by `nTime - nTime % 864,000`, then Keccak-p[800, 12].
  - The active set since Odo is SHA256d, scrypt, Skein, Qubit and Odo. Groestl is refused.
- **MultiShield V4** (`GetNextWorkRequiredV4`):
  - inputs: the median time past of the last block and of the block 50 back, and the last
    block of the same algo;
  - timespan: averaging timespan 750 s (10 x 5 algos x 15 s), damped by 1/4, clamped at -8%/+16%;
  - adjustment: 4% per block of algo imbalance;
  - limit: pow limit `0x1e0fffff`.
  - network.json: `{"rule": "multishield"}` with mainnet defaults and `odo_shapechange_interval`.
- **Chain work** follows DigiByte's `GetBlockProof` since 1,430,000: the geometric mean of the
  next targets of the five active algos (`ApproxNthRoot`), scaled by 2^7. It is used only to pick
  the most-work relayed tip. It was not compared with a node's reported `chainwork` (no node
  here). The relay takes it from the checkpoint's `chainwork`, so only differences matter.
- **Checkpoint history:** a DigiByte checkpoint must carry at least the 60 blocks below it
  (MultiShield's 50-block window plus the median time past), with versions, plus the last block
  of every algo. 100 blocks is ample in practice.
- **Verification:** `vectors/dgb-mainnet-headers.txt` holds 300 consecutive mainnet headers,
  heights 24,653,701 to 24,654,000. They came from the digiexplorer.info Esplora API, and each
  reconstructed header's SHA256d equals the explorer's block id.
  - Every header of all five algorithms (59 to 63 per algo) meets its own target. Any error in a
    hash port would fail with probability about 1 - 2^-60 per header.
  - MultiShield reproduces all 200 real `bits` that follow a 100-header history.
  - A z0 seal anchored on the real tip with MultiShield's exact bits is valid.
- **Pool adapter (built, third pass, 8.6):** DigiByte templates take the algo as a parameter:
  `getblocktemplate [{"rules": ["segwit"]}, "scrypt" | "sha256d"]`, which returns `pow_algo` and
  `pow_algo_id`. This answers 5.6's [verify].

### 8.5 Dogecoin AuxPoW notes (2026-11-30)

- **Submission.** A pool-built Dogecoin block goes to Dogecoin Core as
  `header || CAuxPow || varint(n) || coinbase || txs` through `submitblock`. This is the same
  layout as our `doge_block_bytes` and our relay encoding.
- **Candidate details:**
  - the candidate version `(template & 0xffff) | 0x100 | (0x62 << 16)`;
  - `getblocktemplate [{}]` for Dogecoin;
  - `hashBlock` in CAuxPow is filled with the parent's raw SHA256d (unused by Dogecoin).
- **Chain-id residues.** Two chain ids with the same residue modulo 2^depth share a slot for
  every nonce (`expected_chain_index` is linear in the id). z0 (0x7A30) and DOGE (0x62) collide
  at depth 1, as found earlier. The pool now refuses, at config time, ids that cannot be
  separated within `tree.max_depth`.
- **Proposal checks (third pass):** the pool pre-validates each DOGE candidate with BIP23
  `getblocktemplate {"mode": "proposal"}` before mining, with a placeholder AuxPoW, and probes
  the full treasury claim (one base unit more must be `bad-cb-amount`). It does both for DOGE
  and DigiByte candidates (8.6).
- **Not used:** templates approved by signers. This is the permissioned design the project
  lead ruled out for z0.

### 8.6 Third pass (2026-11-30): DigiByte pool adapter, Quantus anchors, Dogecoin testnet

**Consensus change, anchoring only: a passing parent-position anchor replaces the network-wide
SOAP script.**
- With one treasury script per chain (Q8), a DigiByte parent coinbase pays the DGB treasury,
  not the network-wide `TreasuryParams` script.
- `check_anchors` reports whether a parent anchor passed. If one did, its R5 has already
  governed the parent coinbase (or, for Quantus, the rewards account), and the network-wide
  rule is skipped.
- Co-child-only seals (a Litecoin parent with DOGE) and networks without anchoring keep the
  network-wide rule exactly as before. Superseded 2026-12-07: a co-child alone is refused,
  Litecoin is a registry parent and its coinbase pays the LTC treasury.
- The replays are unchanged.

**DigiByte pool adapter** (`pool`):
- `ParentKind::DigiByteSha256d` / `DigiByteScrypt` request
  `getblocktemplate [{"rules":["segwit"]}, algo]` and check the template's algo bits.
- The parent coinbase pays the project's DGB treasury script, taken from z0d's registry
  (`set_parent_anchor(id, script)`).
- `AnchoredParentRpc` runs before each template:
  - it relays DGB headers to z0d (`getbestblockhash` / `getblockheader <hash> false`);
  - on each new tip, it pre-checks BIP23 proposals: the treasury-paying candidate must be
    accepted and the same candidate claiming one unit more must be refused with
    `bad-cb-amount`;
  - if a check fails, the lane gets no template (fail closed).
- Lane config: `"parent": {"adapter": "dgb", "registry_id": 1, "proposal_check": true}`, on
  the SHA256d or scrypt lane.
- Tested end to end with a DigiByte-shaped stand-in (`pool/tests/e2e_dgb_anchor.rs`):
  - algo-checked templates, SegWit coinbase, header RPCs and proposals;
  - the real CPU miner;
  - anchors required from height 1;
  - the coinbase pays only the project's DGB script.
- The DGB registry entry may use `fixed` bits for DigiByte regtest (`fEasyPow`); MultiShield
  stays mandatory otherwise.

**Dogecoin proposals:**
- `DogeAnchorRpc` pre-checks each new DOGE candidate the same way: a placeholder-AuxPoW
  validation block must be accepted, and a +1 overclaim must be refused with `bad-cb-amount`.
- The Dogecoin stand-in implements proposal mode.

**Quantus (Q13):**
- `z0_qpow::trie`: a Substrate state-trie read-proof verifier.
  - It uses the LayoutV1 node codec and BlakeTwo256, ported from sp-trie 42.0.1's
    `node_header.rs` / `node_codec.rs` (the version Quantus pins), read in the local cargo
    cache.
  - It is checked against proofs that sp-trie itself generated: a scratch crate built offline
    from cached crates and the Quantus Cargo.lock, output in `z0-qpow/vectors`. The cases are
    two keys, 302 keys (hashed values, size continuation) and absence.
  - It also has xxHash64/`twox_128` and BLAKE2b.
- **Relayed Quantus header**: the unsealed header, the nonce, and a read proof at the
  header's own state root of two values:
  - `QPoW::CurrentDifficulty` (U512): the difficulty its child must meet;
  - `QPoW::LastBlockTime` (ms): its time, since Quantus headers carry none.
  - Storage keys: `twox128("QPoW") ++ twox128(item)`; the pallet name is from
    `construct_runtime`, index 5.
- **Validity of a relayed header:**
  - the nonce is not zero and `nonce_hash < U512::MAX / parent's proven difficulty`
    (qpow-math);
  - the number is the parent's + 1;
  - time does not go back;
  - the block hash is the Poseidon header hash over `[PreRuntime(pow_, preimage),
    Seal(pow_, nonce)]`, the exact 110-byte window qp-header requires;
  - chain work adds the difficulty (pallet_qpow's target-based work).
- **QPoW seals anchor in the parent position:**
  - the seal's `parent_hash` is a fresh relayed tip;
  - its `number` is the tip's + 1;
  - the tip's proven difficulty is at least `min_difficulty` (registry; pallet minimum 2^17);
  - the rewards preimage pays the registry's account (the wormhole address of the preimage).
  - The project's Quantus address decodes to that account.
- The checkpoint carries `next_difficulty` (network.json `checkpoint.next_difficulty`, hex).
  Fill it with `state_getStorage` of `QPoW::CurrentDifficulty` at the checkpoint.
- `dev_qpow_unanchored` remains for dev networks that relay no Quantus headers.
- **Pool (`z0-pool --qtc-anchor <id> --quantus-rpc <url>`):** QPoW templates declare the
  Quantus parent anchor, and seals carry it. `qtc_relay` feeds headers and read proofs
  (`chain_getHeader`, `chain_getBlockHash`, `state_getReadProof`) to z0d.
- **Not verified against a live quantus-node** (none runs locally): the RPC JSON field names
  (`zkTreeRoot` etc.) need checking on the dev's quantus-dev. The decoding is unit-tested on
  that shape. The verifier's trie format is verified against sp-trie itself.

**Dogecoin testnet minimum difficulty:**
- `DigiShield { min_difficulty: Some({from_height: 157500, after_seconds: 120}) }`, from
  dogecoin `AllowDigishieldMinDifficultyForBlock` (read 2026-11-30): from height 157,500, a
  block more than 2 x 60 s after its parent may use the pow limit.
- `required_bits` now takes the new header's time. The health floor never counts such a block.
- network.json: `"difficulty": {"rule": "digishield", ..., "min_difficulty": {"from_height":
  157500, "after_seconds": 120}}`.

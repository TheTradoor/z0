# Why z0

An overview for users and exchanges. Every number on this page is the value of the `main` profile in the source tree (`crates/z0-core/src/params.rs`, `crates/z0-node/src/profile.rs`). Where a property is not implemented or not measured, the text says so. The open items are collected in `known-limitations.md` and the trust assumptions in `threat-model.md`.

## Implementation status

1. The public mainnet has not started. The software in this repository is the release candidate, and a public test network runs a branch of it with a one-day reward maturity instead of seven days.
2. Payment proofs are zero-knowledge proofs of 1.9 MB (one input, two outputs) to 2.8 MB (eight inputs) each.
3. Release candidates carry SHA-256 checksum files. Signed releases and builds reproduced by a second builder do not exist yet.

## The pitch

z0 is digital cash built for privacy and for the time after quantum computers.

1. Payments are private by default. The chain does not show who paid whom or how much. Block rewards and staking actions are public records (`privacy.md`).
2. Post-quantum cryptography. Authorization uses ML-DSA-87 (FIPS 204), note delivery uses ML-KEM-1024 (FIPS 203), commitments and nullifiers use SHA3 and SHAKE, and the proof system is a hash-based STARK whose Merkle trees and transcript use Poseidon2 over the BabyBear field.
3. Merged mining. Blocks are sealed by three proof-of-work families that are merge-mined with DigiByte (SHA256d and Scrypt), Dogecoin (Scrypt) and Quantus (QPoW).

- **Final in about 20 minutes, with staking.** Payments are final after about 20 minutes. Stakers earn 30% of every block and will later make finality faster.

4. Exchange tooling. Exchanges get a wallet server with subaddresses, payment proofs and view keys (`exchanges.md`).
5. The largest open items are proof size and proving time on a CPU.

## What makes z0 different

### 1. Private by default

1. Every payment hides the sender, the recipient and the amount. There is no transparent payment type.
2. Amounts and recipients are inside the note, encrypted to the recipient's ML-KEM-1024 key.
3. A spent note is identified only by a nullifier, not by its commitment or address.
4. The proof covers membership in the whole note tree, not a small decoy group.
5. Node-to-node traffic is encrypted, payments are relayed with a Dandelion++ stem phase, and nodes can run over Tor (`privacy.md`).

Public on purpose:

1. Fees, input and output counts, proof sizes and timing.
2. Block rewards: the miner, development, founder and launch-reserve outputs publish amount and recipient.
3. Staking: bond denomination, session keys, votes and the full opening of every staking reward claim (`privacy.md`, "Staking").

The zero-knowledge property of the proofs rests on a masking construction that is the project's own addition to the proof system (`known-limitations.md`).

### 2. Post-quantum primitives

1. ML-DSA-87 signatures (FIPS 204) authorize spends and sign finality votes.
2. ML-KEM-1024 (FIPS 203) with a SHA3-512 key derivation and AES-256-GCM delivers notes.
3. SHA3-512 and SHAKE256 are used for note commitments, nullifiers, block ids and the checks inside the payment relation.
4. The STARK that proves a payment commits to its traces with Poseidon2 over BabyBear (width 24, 16-element digests) and derives its challenges from a Poseidon2 transcript. The d2 owner binding inside a note is also a Poseidon2 commitment. Poseidon2 is an algebraic hash with less cryptanalysis behind it than SHA3.
5. Classical parts: the P2P handshake is a hybrid of X25519 and ML-KEM-1024, light-wallet connections to a public node use ordinary TLS, the parent-chain treasury addresses are ECDSA keys, and the proof-of-work functions are classical.

### 3. Merged mining with three families

1. Three proof families share one chain with a 30-second block target (`parent-chains.md`). Each family runs its own difficulty adjustment and aims at 90 seconds while all three are active.
2. SHA256d is anchored on DigiByte. Scrypt is anchored on DigiByte or Dogecoin. QPoW is anchored on Quantus.

  An attacker strong in one family needs about 3x that family's honest hashrate.

3. Any pool can merge-mine z0 with the open pool software. Block validation contains no signer and no allowlist.
4. Treasury rule. Consensus requires that 100% of the value of the parent-chain coinbase goes to the z0 treasury address of that chain. The three treasury addresses are fixed in the source and at genesis and are single-key addresses held by the project. A parent-chain miner who seals z0 blocks is paid in Z0 only.
5. A z0 seal references a recent parent-chain header. The seal hash must meet the z0 target and does not have to be a valid parent block.

### 4. Final in about 20 minutes, faster later

- **What it means.** Like a cheque that has cleared: after about **20 blocks (about 20 minutes)** a z0 block can no longer be undone on a node. Wallets and the exchange API show a plain `final: true` flag (`exchanges.md` section 5).
- **Today.** A simple depth rule (dev).
- **Planned.** Staking checkpoints become finality, and the wait is then lowered toward 1 block (`roadmap.md` gate 3).
- **After the first release.** "Aegis" instant confirmations are planned (`roadmap.md`).

### 5. Staking

1. 30% of every block's base subsidy is set aside as the staking budget of its epoch. An epoch is 2,880 blocks, 24 hours at the block target.
2. A staker locks coins in bonds of 100, 1,000, 10,000 or 100,000 Z0. The minimum stake is 100 Z0. A bond has no fixed term. It becomes active 2 epochs after creation and can exit 8 epochs after the epoch of its unbond request.
3. An active bond attests once per epoch and claims its share of the previous epoch's budget. Budget that nobody claims is never issued.
4. Checkpoint votes count once a tenth of the supply is bonded in at least 16 bonds. Until then no stake finality exists. A checkpoint is every 10th block, and a link between checkpoints needs votes of at least 2/3 of the full eligible weight.
5. Penalties. Two attestations for one epoch duty with different checkpoints reveal the bond's stake secret: that removes the bond from staking and returns its coins through a normal exit. Two conflicting checkpoint votes by one session key remove that key from voting for the rest of its 360-block key period, and the bond is not forfeited. Being offline has no penalty.
6. Staking is not anonymous in the way payments are. See `privacy.md`, "Staking".

### 6. Proof size and proving time

Measured on 2026-12-06 with the CPU prover on an Intel Core i9-13900H under WSL2 (23 GB RAM), parameter set `fork-pq128-zk-m5pre-k2-list4`, one fresh proof each:

| Proof | Proof bytes | Prove (s) | Verify from bytes (s) | Peak memory (GiB) |
|---|---:|---:|---:|---:|
| payment 1x2 | 1,924,984 | 44.1 | 1.29 | 1.74 |
| payment 2x2 | 2,120,751 | 51.1 | 1.60 | not remeasured |
| payment 8x2 | 2,764,999 | 201.1 | 3.70 | 5.37 |
| stake attestation | 1,798,994 | 31.9 | 0.81 | 1.2 to 1.6 |
| bond creation, 1 input | 1,452,281 | 30.4 | 0.84 | 1.2 to 1.6 |
| bond exit | 1,887,982 | 41.0 | 1.37 | 1.2 to 1.6 |

1. Payments ran as the wallet's prover runs them, with the proving key from its cache (loading it took 11 to 22 s more). The peak memory of the payments (1.74 and 5.37 GiB) and of the stake proofs (1.2 to 1.6 GB, with cached keys) was measured after the proof sizes, which did not change. The first proof of a prover session also builds the proving key, which takes minutes per shape.
2. The shapes 1x1, 2x1, 3x2, 4x2 and 6x2 were not measured with this parameter set. The 8x2 proof took 98 s and 93 s with the release `pa2-prover` and the pinned key package (2026-12-07); the 201 s above is not explained yet.
3. GPU proving of this format has not been measured.
4. Security: 128 bits under the list-decoding bound of BCHKS25, which is not yet refereed, and about 117 bits under refereed bounds (`known-limitations.md`, 1.1). A later release can move to parameters proven under refereed bounds, or to smaller proofs (`roadmap.md`).

### 7. Exchange integration

What an exchange gets (`exchanges.md`):

1. Its own node and its own wallet server, with no third-party server.
2. A wallet RPC modelled on Monero's `monero-wallet-rpc`.
3. One subaddress per customer, so no memo is needed.
4. Payment proofs (`z0pay1...`) for withdrawal disputes.
5. Watch-only servers with view keys, so spending keys can stay offline.
6. `getsupply`, which lets anyone recompute the supply from their own node.
7. Each withdrawal needs one proof with the cost shown in section 6.

## How z0 compares

Short summary. Other projects' figures are their own claims.

| | Privacy | Post-quantum | Finality | Mining security | Proof speed |
|---|---|---|---|---|---|
| **z0 (not launched)** | Default; whole-chain anonymity set | ML-DSA-87, ML-KEM-1024, SHA3; Poseidon2 inside the proof system | ~20 min (depth 20); staking checkpoints planned | Merged mining with DigiByte, Dogecoin and Quantus | 44 to 201 s on a CPU, 1.9 to 2.8 MB per proof |
| **Monero** | Default; ring of 16 (whole-chain with FCMP++, not yet on mainnet) | No | Probabilistic; 10-block spend lock | Its own PoW | Small proofs, practical today |
| **Zcash** | Optional shielded pools; a transparent pool also exists | No ("recoverable" pool; PQ planned end 2027) | Probabilistic; 25 s blocks | Its own PoW | Seconds; ~5 KB per action |
| **Dusk** | Private model plus a public model | No | Seconds (stake-based) | No mining (proof of stake) | Not published |
| **Aleo** | Private records, chosen per app | No | Instant (stake-based BFT) | Stake-based, plus a prover puzzle | Not published |
| **Abelian** | Three levels; ring of 7 | Yes, own pre-standard lattice schemes | Probabilistic; 256 s blocks | Its own hybrid GPU + ASIC PoW | Practical today; ~32-37 KB per tx |
| **Genoryn** | Default (fees, sizes and payouts visible) | Hybrid encryption; hash-based proofs | None ("10 confirmations") | New, small, single algorithm | ~0.5 s claimed |
| **Soqucoin** | None live | Signatures only (ML-DSA-44) | 288-block max reorg (~4.8 h) | Merged with Litecoin/Dogecoin | No privacy proofs |
| **Quantus** | Public accounts; optional "wormhole" pool hides deposit-to-exit links | Yes: ML-DSA-87/65, Poseidon2 hashing | ~20 min (depth 100 at 12 s) | Its own single GPU PoW | Milliseconds to verify; 151-384 KB batch proofs |

Where z0 is behind:

1. Proof size and proving time.
2. Mobile wallets. The light mode of the desktop wallet trusts the node it connects to (`privacy.md`).
3. Address length. A full address carries post-quantum public keys and is about 2,900 characters. A registered short address is 62 characters and costs a 0.01 Z0 burn (`short-addresses.md`).
4. Finality time compared with stake-based chains.
5. Listings, SDKs and operating history. Monero, Zcash, Abelian, Soqucoin and Quantus run live networks and z0 does not.

## What is done and what is not

### Implemented in this repository

1. Three merged-mining families with a 30-second block target and the parent-chain treasury rule.
2. Issuance with a 63,000,000 Z0 cap, the genesis premine, the founders' reward, the 60/30/10 split of the base subsidy, fees above a burned floor to the miner and a reward maturity of 20,160 blocks (`issuance.md`).
3. Private payments with zero-knowledge proofs. Main and test accept only the `pa2-d2-pqzk` payment suite and the `sa2-pqzk` stake suite.
4. Encrypted P2P transport, Dandelion++ relay and SOCKS5 support for Tor.
5. Staking with open-ended bonds, per-epoch reward claims and checkpoint votes.
6. Desktop wallet: 24-word phrase, encrypted wallet file, send and receive, subaddresses, short addresses, view keys, payment proofs, staking, a built-in node and a light mode.
7. Exchange wallet RPC, supply RPC and a block explorer.

### Not done

1. Proof compression.
2. Signed releases and independently reproduced builds.
3. Forfeiture of a bond for conflicting checkpoint votes (built, off at launch).
4. The remaining entries of `known-limitations.md`.

### Planned after launch (`roadmap.md`)

1. Instant confirmations backed by stake (called zFlash in public text and Aegis in earlier design documents). No code exists.
2. Time-locked funds (Safe).
3. Private smart contracts and private tokens.
4. Mobile wallet.
5. Atomic swaps.

## FAQ

**Can I buy or use z0 today?**
No. The public mainnet has not started. Coins on the test network have no value and the network can be reset.

**Is z0 private?**
Payments hide sender, recipient and amount behind a zero-knowledge proof. Rewards, staking actions, fees and transaction shapes are public. The open questions of the zero-knowledge construction are listed in `privacy.md` and `known-limitations.md`.

**Why post-quantum now?**
Data recorded today can be attacked later. z0 uses the NIST post-quantum standards for signatures and key encapsulation from genesis, so keys and addresses need no later migration.

**Do miners have to leave DigiByte, Dogecoin or Quantus?**
No. They keep mining those chains and add z0 through merged mining. A pool runs a z0 node next to its parent-chain node. For Quantus, a pool needs the patched quantus-node from this repository and the z0 miner (`parent-chains.md`).

**Who gets the parent-chain rewards?**
For every z0 block, consensus requires the parent-chain coinbase used in the seal to pay 100% of its value to the z0 treasury address of that chain. Miners are paid in Z0. The treasury addresses are single-key addresses held by the project, and the protocol does not constrain how those funds are used.

**How long until a deposit is safe?**
About 20 blocks, roughly 20 minutes, when the wallet shows `final`. This should get shorter once staking checkpoints arrive (`exchanges.md` section 5).

**What can an exchange or auditor see?**

1. The total supply, all block rewards, the development share, the founders' reward and the premine output.
2. A specific payment, if someone shares a payment proof.
3. A wallet's history, with that wallet's view key (`privacy.md`, `exchanges.md`).

**Is there a premine?**
Yes. The genesis block issues 1,890,000 Z0 to one output that the code names the launch reserve. It is unlocked from genesis: it has no reward maturity and can be spent or bonded at once. The full allocation of the 63,000,000 Z0 cap, from `crates/z0-core/src/params.rs`:

| Allocation | Amount (Z0) | Share of cap | Schedule |
|---|---:|---:|---|
| Genesis premine (launch reserve) | 1,890,000 | 3.00% | one output in the genesis block, unlocked |
| Founders' reward | 2,520,000 | 4.00% | 1,260,000 Z0 to each of two founders, paid per block over heights 1 to 3,153,600 (three years at 30 s): 0.39954338 Z0 per founder per block for the first 2,836,800 blocks, then 0.39954337 Z0. Each output has the reward maturity of 20,160 blocks |
| Development share | 5,859,000 | 9.30% | 10% of the base subsidy of every block |
| Staking budget | 17,577,000 | 27.90% | 30% of the base subsidy of every block, paid only against staking claims. Unclaimed budget is never issued |
| Miners | 35,154,000 | 55.80% | 60% of the base subsidy of every block, plus rounding atoms and fees |
| Total | 63,000,000 | 100.00% | |

The three shares of the base subsidy are computed per block with floor rounding and the miner receives the rounding atoms, so the development and staking totals are slightly below the figures shown and the miner total slightly above. The base subsidy is 58,590,000 Z0 in total: 63,000,000 minus the premine and the founders' reward. The premine, the founders' reward and the development share together are 10,269,000 Z0, 16.30% of the cap. `issuance.md` has the schedule by height.

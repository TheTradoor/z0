# z0 roadmap

This is the single overview of what is done, what comes before the first release, and what comes after. Details live in the linked docs. Decisions are recorded with dates in each doc.

## Now: dev network (running on two servers)
- Three merged-mining families: SHA256d (eCash), Scrypt (Litecoin, with Dogecoin as a sibling), and QPoW (Quantus), with 60 s blocks. See parent-chains.md.
- 60/30/10 issuance, a 63M cap, and fees above a burned floor going to the miner (issuance.md).
- Mined and staking rewards mature after 1 week (10,080 blocks).
- Finality: 20 blocks (about 20 min), a depth rule (dev).
- Private payments (OpenVM proofs, not zero-knowledge yet), encrypted PQ P2P and Dandelion++ (payments.md, privacy.md).
- Staking S1 in dev mode (staking-proposal.md).
- Desktop wallet (Slint):
  - z0 addresses, a 24-word phrase, an encrypted wallet file;
  - send, receive and an address book;
  - Stake / Claim with auto-attest;
  - payment proofs, subaddresses, view keys.
  See wallet.md.
- Exchange wallet RPC (exchanges.md), z0d supply RPC and an explorer.

## Before the first release (gates)
1. **Fast, real zero-knowledge proofs**. This is the top priority. Target: seconds per payment.
   - M2 post-quantum parameters (done) and their speed-up;
   - M3/M4 zero-knowledge masking;
   - M7 dedicated payment circuits, with GPU proving and the approved "d2" key binding;
   - M5 final proof shape and pins.
2. **Private staking proofs:** P2. First OpenVM stake guests, then dedicated circuits, then zero-knowledge.
3. **Staking checkpoints become finality** (S2/P7). The depth rule is then lowered toward 1 block.
4. **Open cryptographic questions.** The gate items of crypto-review.md are answered before mainnet, and there is no mainnet with non-ZK proofs.
5. Real treasury addresses, production network parameters, release signing and reproducible builds.

## After the first release

Order after mainnet, as on z0.network:

1. **Light node and mobile wallet:** z0-voter, a small staking voter for a VPS or a home device (1 CPU, 1 GB). It holds only a bond's voting key, never the key that spends coins. The desktop wallet prepares its proofs ahead and pairs with it by QR. Offline is never slashed. Then the mobile wallet with a light node of its own behind it, so a phone checks the chain itself instead of trusting a server. It follows the proof work: smaller proofs, lower memory and faster proving are what make proving and verifying on a phone practical.
2. **Protected and instant payments:** the Safe for protected savings, smaller payment proofs so more payments fit in each block, and Aegis for instant private payments.
3. **Programmable private cash:** private smart contracts, confidential assets and escrow.
4. **Cryptographic agility:** a hash-based signature family (SLH-DSA, FIPS 205) alongside ML-DSA, so the network can change primitives through a reviewed upgrade. Also length-bound sponge hashing in the proof system (absorb the input length or pad10*; changes every key, so do it at a key freeze after mainnet). Research item, subject to security and performance review.

Details:

- **Aegis protocol:** instant confirmation and instant spendability. Stakers sign a lock on a payment's inputs within seconds, and nodes refuse conflicting spends. It builds on the staking duty framework, which already reserves a duty type for it, and needs fast proofs.
- **Private smart contracts** on chain (zero-knowledge contracts), together with Aegis.
- **Safe / Vault:** time-locked and multi-party protected funds. The wallet's Vault page is already reserved for it.
- Private assets/tokens and escrow.
- **Smaller proofs:** mainnet starts with WHIR queries in the list-decoding regime (`fork-pq128-zk-m5pre-k2-list4`, about 1.9 MB per 1x2 payment), 128 bits under the BCHKS25 bound, which is not refereed, and about 118 bits under refereed bounds. Planned, in order: narrower circuits (Poseidon2 sponge, digest bytes, Keccak and GHASH spread over more rows; about 8,000 column openings instead of 23,000), 13-element digests after a Poseidon2 review, together about 1.2 MB per 1x2 payment; then parameters proven under refereed bounds. Each step changes every key.
- **Ways to stake (decision 2026-11-30):** (1) the desktop wallet with its built-in node on the user's own computer; (2) the user's own full node with the CLI wallet and its staking daemon; (3) optionally, a small `z0-voter` on a VPS for people who do not keep a computer on (it holds only the voting key and the bond's staking secret, never the spending key). Being offline is never slashed. The phone is a wallet only, later.
- **Mobile wallet with a light node (owner, 2026-12-09):** Slint on Android and iOS, the same wallet core as the desktop, and a light node running behind it on the phone. The node keeps headers, stake checkpoints and the wallet's own notes, verifies proofs itself and syncs privately (Tor by default, no single project server). Payments are proven on the phone, so they need the smaller and faster proofs and the lower memory from the proof work above.
- Atomic swaps with the chains we already merge-mine (LTC, DOGE, XEC, BTC).
- **Rewards for orphaned sibling blocks:** pay a share of the reward to valid blocks that lose a race by a few seconds, so that small miners with slower propagation lose less to it.
- Scoped viewing, governance, services and explorer extensions, and capacity work.

## Principles
- Fast at all times: optimise wherever needed.
- Merged mining is permissionless: no signer-approved templates (parent-chains.md).
- Never push to or change other projects' repositories; z0 adapts on its own side.
- No weaker fallback: privacy and post-quantum security are not traded away for speed.

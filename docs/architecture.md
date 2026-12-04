# Architecture

z0 is a private payment chain whose keys, signatures, note encryption and proofs are post
quantum. Value lives in notes
that the chain sees as hash commitments. A payment spends notes by publishing their nullifiers
and proves in zero knowledge that it is authorized and balanced. Blocks are produced by merged
proof of work in three families and finalized by checkpoint votes of private stake.

This page gives the overall structure. The other documents in this directory go into each
part:

| Document | Subject |
|---|---|
| [consensus.md](consensus.md) | blocks, proof of work, difficulty, fork choice, finality |
| [privacy.md](privacy.md) | notes, encryption, authorization, what is public |
| [proofs.md](proofs.md) | the proof system and the payment and stake circuits |
| [staking.md](staking.md) | private bonds, rewards, attestation, penalties |
| [issuance.md](issuance.md) | block reward rules, fees, treasury |
| [addresses.md](addresses.md) | address formats |
| [running-a-node.md](running-a-node.md) | build, run, RPC, wallet, exchanges |

## Primitives

| Purpose | Primitive |
|---|---|
| Spend authorization, votes, governance, P2P identity | ML-DSA-87 (FIPS 204) |
| Note encryption to the recipient | ML-KEM-1024 (FIPS 203), SHA3-512 KDF, AES-256-GCM |
| Commitments, nullifiers, Merkle trees, domain separated hashes | SHA3-512 |
| Proofs | zero knowledge STARK over BabyBear, Poseidon2 Merkle hashing, no trusted setup |
| P2P key exchange | X25519 and ML-KEM-1024 combined (hybrid) |
| Proof of work | SHA256d, Scrypt, QPoW |

The relation hashes frame every field (a 4 byte big endian length before it) and start with
a versioned domain string such as `z0.relation.note-commitment.v3`.

## Crates

| Crate | Role |
|---|---|
| `z0-core` | amounts (1 Z0 = 10^8 atoms), the per block emission rules, the 60/30/10 allocation, epoch supply accounting |
| `z0-crypto` | ML-DSA-87 authorization keys, the ML-KEM-1024 note envelope, encrypted wallet backups |
| `z0-relation` | notes, capabilities, commitments, nullifiers, the note, origin and nullifier trees, the payment statement and the native payment relation, the address registry handle and the burn capability |
| `z0-stake` | the stake relations: bond creation, bond exit, attestation with reward claim, unbond request, the equivocation tag |
| `z0-ledger` | the state machine: trees, spent set, anchors, issuance policy, staking, checkpoint finality, governance updates, registry and burns, the block journal |
| `z0-mining` | the block header, AuxPoW and QPoW seals, per family ASERT, fork choice, parent header relay and anchoring, the parent treasury rule |
| `z0-qpow` | verification of Quantus compatible QPoW seals |
| `z0-address` | Bech32m addresses and short addresses |
| `z0-node` | `z0d`: network profiles, the encrypted P2P transport, Dandelion++ relay, mempool, JSON RPC, the public light wallet RPC, proof suite verifiers |
| `z0-wallet` | keys, recovery phrase, scanning, sending, prover drivers, subaddresses, view keys, the staking daemon, the `z0-wallet` CLI and `z0-wallet-rpc` |
| `z0-explorer` | a read only block explorer over a node |
| `circuits/payment-air` | the payment circuit (PA2) and its prover `pa2-prover` |
| `circuits/stake-air` | the stake circuits (SA2) and their prover `sa2-prover` |
| `stark-backend` | the STARK backend with the zero knowledge and PQ128 extensions the circuits run on |

The Rust relations in `z0-relation` and `z0-stake` are the specification. The circuits are
tested against them differentially: a circuit must accept exactly the witnesses the native
checker accepts.

## State

The ledger keeps, per branch:

| Structure | Form |
|---|---|
| Note tree | append only SHA3-512 Merkle tree of note commitments, depth 32 |
| Origin tree | append only tree of origin records (height, kind, note version) parallel to the note tree, depth 32 |
| Spent set | sparse Merkle tree of nullifiers, depth 512 |
| Anchors | the note tree root after each block |
| Supply state | issued, burned, open staking budgets and claims |
| Stake state | bond registry, unbond requests, ended set, vote nullifiers, slashed tags, tallies |
| Finality state | session key registrations, vote links, justified and final checkpoints |
| Registry | short address handles and their capabilities |
| Governance | signed registry updates and their activation heights |

All of it is bound into `state_digest` and reverts with its blocks on a reorganization. Nothing
at or below the finalized height can be disconnected.

The origin tree records for every note whether it is an ordinary output or a reward output and
at which height it was created. The payment proof checks the note's origin record against it,
which is how reward maturity is enforced without revealing which note is spent.

## How a payment flows

1. **Witness.** The wallet picks input notes and asks its node for a spend witness
   (`getspendwitness`): an anchor (a final note tree root inside the anchor window), each
   input's Merkle path under it, each input's origin record and path, and the exact context the
   ledger will hand the verifier. The reference height r is the current tip.
2. **Outputs.** The wallet builds the outputs: the recipient's note and a change note to itself
   (zero value if the input matches exactly). Each output opening is encrypted to its recipient
   with ML-KEM-1024 and AES-256-GCM.
3. **Statement and signature.** The public statement holds the chain id, protocol version,
   validation tag, anchor, input nullifiers, output commitments with their envelopes, the fee and
   an attachment field. The owner key signs a message bound to the statement with ML-DSA-87.
4. **Local check.** The wallet runs the native relation on the full witness, so a bad witness
   fails in milliseconds and never reaches the prover.
5. **Proof.** `pa2-prover` proves the payment relation for the payment's shape (inputs x
   outputs). The signature, the keys, the amounts and the paths stay inside the witness.
6. **Submission.** The wallet submits statement, proof and r (`submitpayment`). The node runs
   admission and relays the payment along a Dandelion++ stem.
7. **Inclusion.** A miner includes it in any block whose parent p satisfies r <= p <= r + 480
   (the payment window, 4 hours at 30 s). The new outputs enter the note and origin trees, the
   nullifiers enter the spent set.
8. **Receipt.** The recipient's wallet downloads blocks, trial decrypts each output envelope
   with its ML-KEM key and recognizes its notes. A received note can be spent once its block is
   final, because anchors must be final.

## How a node verifies

Admission to the mempool (`crates/z0-node/src/mempool.rs`) checks, cheapest first: size bounds,
canonical statement encoding, chain id, protocol version and validation tag, nullifiers neither
spent nor pending, the reference height inside the payment window, the anchor eligible, then the
proof against the context the ledger derives from its own state at r. Nothing about anchors,
origin snapshots, heights or spent status is taken from the submitter.

A block is checked in this order (`crates/z0-mining/src/chain.rs`):

1. known parent, header version, family index, height
2. timestamp strictly after the median of up to 11 predecessors, deferred (not invalid) when
   more than 15 minutes ahead of local time
3. the target equals the family's ASERT target computed from the parent
4. body root and header commitment
5. the seal of the header's family against that target
6. parent anchoring: the relayed parent headers and at least one valid anchor
7. the parent treasury rule
8. the ledger: payments, stake transactions, reward outputs, fees, limits, as described in
   [consensus.md](consensus.md) and [issuance.md](issuance.md)

Each payment proof is verified against a context built only from ledger state. Verification
is a deterministic function of (statement, proof, context), so the mempool does not repeat it
when it builds block templates from admitted payments.

## Network profiles

`z0d` runs one of three profiles (`crates/z0-node/src/profile.rs`):

| Profile | Name | Parameters from | Address prefix |
|---|---|---|---|
| main | `z0-main` | `genesis.json`, checked against the profile at every start | `z0` |
| test | `z0-test` | `genesis.json`, same rules as main | `z0t` |
| dev | `z0-dev...` | `network.json` | `z0dev` |

Main and test share every consensus rule. A dev network is for development and tests and may
deviate. Every value in this documentation is the main profile's unless stated otherwise.

## Future work

The following are not part of this release: zFlash (staker signed locks for instant
confirmation of payments), Safe (time locked and multi party protected funds), a light voter
that holds only a bond's voting key, compressed proofs, private smart contracts and
confidential assets, a hash based signature family (SLH-DSA, FIPS 205) beside ML-DSA, and length bound sponge
hashing in the proof system (Merkle and transcript) as defence in depth.

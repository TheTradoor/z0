# History

This page keeps the names and dates that the rest of the repository no longer uses. It is the only document that uses the words "lab" and "rehearsal".

## Names until 2026-11-30

Until 2026-11-30 the private chain was called the lab chain (`z0-lab`, address prefix `z0lab1`), and a planned private mainnet-rules chain was called the rehearsal (`z0-rehearsal`). Decision of 2026-11-30: what runs privately is mainnet (`z0-main`), initialised again from block 0 for the public launch with the same binaries. The lab chain is discarded, so its bytes did not have to be kept.

| Until 2026-11-30 | Now |
|---|---|
| crates `z0-relation-lab`, `z0-stake-lab`, `z0-crypto-lab` | `z0-relation`, `z0-stake`, `z0-crypto` |
| `z0-lab-verifier`, `z0-lab-prover` and the `z0-lab-*-guest` programs (OpenVM) | `z0-openvm-verifier`, `z0-openvm-prover`, `z0-openvm-*-guest`: optional dev tooling, not in release builds |
| eight research crates `z0-*-proof-lab` in the workspace | `research-crates/`, their own workspace |
| hash domains `z0.lab.relation-lab.*`, `z0.lab.stake-lab.*`, `z0.lab.crypto-lab.*` | `z0.relation.*`, `z0.stake.*`, `z0.crypto.*` (same item names and versions) |
| signing context `z0 lab crypto laboratory authorization v1` | `z0 authorization v2` |
| lab envelope magic | `Z0ENV002` |
| profiles `lab` and `rehearsal`; rehearsal stand-ins | `main` and `test` from `genesis.json`; `dev` from `network.json`, with dev options for dev networks that run mainnet rules |
| `lab_stake_native`, feature `lab-stake-native` | `dev_stake_native`, feature `dev-stake-native` (dev networks only) |
| features `private-lab-fixtures`, `lab-test-hooks` | `prover-input`, `test-hooks` |
| the private "lab transport" (`lab_payment`, `lab_stake`, `LabContext`, `check_lab_payment`, ...) | the prover input transport (`transport`, `TransportContext`, `check_transport_payment`, ...) |
| `docs/lab-deployment.md` | `docs/deployment.md` |

## Earlier label rename (2026-11-25)

On 2026-11-25 the hash labels were renamed from the project's earlier working labels to `z0.lab.` and `z0.r.`, keeping every label's length, because five research proof crates fix their circuit geometry by preimage length. The wallet backup magic became `Z0BKUP01`. Stored vectors were regenerated with three independent methods (Python `hashlib` over the stored preimages, a fixed-point rewrite of nested JSON records, and the original research generators), each verified against the old data first. Research generators that need inputs outside the repository stayed in a staging tree outside the repository.

The 2026-11-30 rename does not keep lengths. The research proof crates under `research-crates/` and the data under `research/` keep the `z0.lab.` labels they were measured with and are not part of any release build.

## The lab chain (2026-11-25 to 2026-11-30)

Two project servers ran the lab chain: three mining families (SHA256d through eCash, Scrypt through Litecoin with Dogecoin as a sibling child, QPoW through a Quantus dev chain), 60 s blocks, regtest parents, placeholder treasuries. Dates:

1. 2026-11-25: first deployment, then resets to three families and to the 60/30/10 issuance rule.
2. 2026-11-26: resets for the payment window and depth finality. Private payments enabled with the OpenVM verifier (about 20 minutes per proof). QPoW live. Encrypted, authenticated P2P and Dandelion++ relay.
3. 2026-11-29: depth finality lowered to 20 blocks. Payouts accepted as z0 addresses.
4. 2026-11-30: duplicate-commitment rule and fees to the miner. OpenVM stake proofs on. Payment suite 2 (PA2-V1, dedicated circuits: about 25 s on CPU, about 1 s on GPU, about 6 MB) active from height 5600. Stake suite 2 (SA2-V1) active from height 5685. Checkpoint finality configured from height 7200.

Network profiles (`main`, `test`, `dev`, and the then `lab` and `rehearsal`) were built on 2026-11-30, the same day the project lead made the lab chain's successor mainnet. The plan before that decision, which kept the lab chain's bytes and introduced a new relation version for mainnet, is in the git history of `docs/mainnet-plan.md`.

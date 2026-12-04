# Proofs

Every payment and every stake action on z0 carries a zero knowledge proof. The proofs are
STARKs: they rely on hash functions only, need no trusted setup and contain no elliptic curve or
pairing assumption. This page describes the proof system, the circuits and how a network pins
them. Sources: `stark-backend/`, `circuits/payment-air`, `circuits/stake-air`,
`crates/z0-node/src/{profile,params,stake_suites}.rs`.

## Proof system

The backend in `stark-backend/` is a fork of the OpenVM STARK backend (v2.1.0). It implements
SWIRL, a multilinear protocol: a LogUp-GKR fractional sumcheck for lookups and buses, a batched
zerocheck sumcheck for the constraints, a stacked opening reduction and the WHIR polynomial
commitment scheme.

| Item | Main |
|---|---|
| Base field | BabyBear (p = 15 * 2^27 + 1) |
| Challenge field | degree 10 extension of BabyBear |
| Merkle hash | Poseidon2 over BabyBear, width 24, 16 element digests |
| Security target | 128 bits in the quantum random oracle model (M-QROM 128 preset), no grinding |
| Parameter set id | `fork-pq128-zk-m5pre` |

The fork adds, behind feature flags that the main build enables:

| Feature | Effect |
|---|---|
| `pq128` | the post quantum configuration and an estimator of its soundness |
| `hiding-merkle` | salted Merkle leaves for trace and codeword commitments |
| `zk` | masked sumchecks, a zero knowledge GKR, blinded trace extensions and hidden openings |
| `shared-preprocessed` | one preprocessed commitment shared by all AIRs of a proof |
| `compact-proof` | a de-duplicating encoding of the WHIR Merkle paths |

The estimator runs on the verifying keys of the payment circuits for the shapes 1x1 to 4x2 and
8x8, and the test fails unless each meets the 128 bit target and every opening is fully hidden
(`circuits/payment-air/pqzk/tests/pqzk_layout.rs`).

The STARK relies on the collision resistance of Poseidon2 for its commitments. The relations
themselves use SHA3-512, SHA3-256 and SHAKE as specified by z0, and these are computed inside the
circuits.

## Payment circuit (PA2)

`circuits/payment-air` proves the payment relation of `z0-relation` (see
[privacy.md](privacy.md)) with dedicated AIRs instead of a virtual machine:

| Component | Proves |
|---|---|
| Keccak-f[1600] and sponges | SHA3-512, SHA3-256, SHAKE128, SHAKE256 over framed byte strings |
| Merkle | note membership and origin inclusion, depth 32 |
| ML-DSA-87 | FIPS 204 verification of the spend signature against the d2 owner binding, with NTT and Poseidon2 commitment AIRs |
| ML-KEM-1024 | the deterministic encapsulation of each output envelope |
| AES-256-GCM | every ciphertext byte of each envelope |
| Conservation | per asset balance, zero amounts, overflow, the fee |
| Comparisons | reward maturity and origin heights |

Each shape (inputs x outputs) is one AIR set with fixed trace heights, so a proof reveals only
its shape, which is public anyway. The verifier rebuilds every public value from public bytes
(the statement, the ledger context, the authorization message digest). The reward maturity is
a public value too, not a circuit constant: a proof made for one maturity fails under a
verifier set for another.

The main package `PA2-MAIN` (kind `pa2-d2-pqzk`, suite 2) pins these shapes:

```
1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2
```

Its manifest starts with `maturity 20160` and `note 3`.

## Stake circuits (SA2)

`circuits/stake-air` proves the relations of `z0-stake` with the same components plus three
small AIRs: the equivocation tag `t = a + c * k mod 2^255 - 19`, byte comparisons, and digest
inequality (for the rule that voting, session, owner and claim keys differ).

| Program | Proves |
|---|---|
| `attest` | an eligible bond attests a checkpoint and receives its claim note, or registers a session key. Proves the bond is in the epoch snapshot, is active, is not in the ended set, and that the voting key signed. Publishes the vote nullifier and the equivocation tag. |
| `create<n>` | n ordinary notes become one bond note. Proves input ownership, origin and maturity as a payment does. |
| `exit` | a bond becomes an ordinary note with an encrypted envelope. |
| `unbond` | the owner of an open ended bond ends it, signed with the owner key. |

The main package `SA2-MAIN` (kind `sa2-pqzk`, suite 2) has the manifest line
`params 2880 20160 3` (epoch length, reward maturity, note version) and `binding d2` (bond
creation proves the d2 owner binding of its inputs).

## Suite pinning

A proof suite is a suite id, a kind, a parameter set id and a key directory whose
`manifest.txt` lists every verifying key. `genesis.json` pins the SHA3-512 of each manifest.
For main and test the build itself also fixes the two packages (`crates/z0-node/src/profile.rs`):

| Package | Directory | Manifest SHA3-512 |
|---|---|---|
| PA2-MAIN | `payment-suites/pa2-main` | `e12c6bed55027679d32a18e421bd0e8c8e3918ad5593f3c0db3d54f12b0e258209bcf75f4325198b02ee7606de77f5e13f4fad00274321b979a98efa9b0d4082` |
| SA2-MAIN | `stake-suites/sa2-main` | `ae9c1564c8ea56ae6cf5ed1dc1f317775bccd5b49fbb03a61caa6d956538da713a8ff044b4cf1d32e311922bf69e53f0cfbdf48c36a9562fa4bcb37d3b036b8b` |

z0d refuses to start on main or test if a key directory does not hash to its pin, if a
manifest's maturity, epoch or note version differs from the profile, or if a suite is not the
zero knowledge kind. A wallet prover compares its own kind, manifest and parameter set with the
node's suite (`getpaymentsuites`, `getstakesuites`) before it builds a witness. Changing a suite
takes a new release.

## Provers

| Prover | Proves | Devices |
|---|---|---|
| `pa2-prover` | payments | CPU, and a CUDA build in `circuits/payment-air/gpu/pqzk` |
| `sa2-prover` | stake actions | CPU |

`pa2-prover serve` is the session mode the wallet starts: requests on standard input, answers
on standard output, no network port. It checks the manifest pin before it is ready and keeps
the last proving key in memory between proofs. With `--device auto` the CUDA build proves a
shape on the GPU only when its modelled peak memory fits the device:

```
peak = 1,894 MiB + 1,178 MiB * inputs + 307 MiB * outputs
```

(`circuits/payment-air/src/lib.rs`). The witness never leaves the machine. Prover input files
are written to a private directory and removed afterwards.

## Sizes and times

| Item | Value | Source |
|---|---|---|
| Payment or stake proof, uncompressed | about 4 to 9 MB | `profile.rs` `PROOF_NOTICE` |
| Largest proof a block accepts | 28 MiB per proof | `profile.rs` |
| Block limit | 32 MiB | `profile.rs` |
| Withdrawal proof on a CPU | about 1 to 3 minutes, 5 to 12 GB of memory | `packaging/release/QUICKSTART.md` |

Proofs are not yet compressed. Times depend on the shape and the hardware. The benchmark
scripts in `circuits/payment-air/bench` measure them on a given machine.

## Testing against the specification

Each circuit has a native twin in Rust (`check_transport_payment`, the `z0-stake` checkers). The
differential tests feed the same witness to both and require the same answer, including for
mutated witnesses that a correct circuit must refuse.

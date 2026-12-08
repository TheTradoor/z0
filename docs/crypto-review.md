# Cryptographer review package

Status: 2026-11-30. This is the single index of the open cryptographic questions of z0, written
as questions for a reviewer. Each item points to the document that holds the details, the evidence
already collected (tests, measurements), and our current answer. **No mainnet with
non-zero-knowledge proofs** (roadmap.md).

## Scope

The suites pinned for mainnet are single-layer proofs in the
Poseidon2 configuration. The SHA3-512 and SHAKE256 root layer named below belongs to the proof
compression work, which is not part of the release candidate. Staking penalties as
implemented: attestation equivocation forfeits the bond, and conflicting checkpoint votes
eject the session key without forfeiting the bond (items S-4 and FIN).

## In one paragraph

z0 is a private cash chain. Payments and staking actions are proven with a STARK-family proof
system (our fork of OpenVM stark-backend v2.1.0, "SWIRL": GKR LogUp, batched zerocheck, a stacked
reduction and the WHIR polynomial commitment). It runs at a post-quantum parameter set
(BabyBear^10, Poseidon2-24 inside, SHA3-512/SHAKE256 at the root). We added zero-knowledge
masking, and we replaced the general-purpose zkVM with dedicated circuits (AIRs) for the payment
relation (ML-DSA-87 authorization, ML-KEM-1024 + AES-256-GCM envelopes, SHA3 commitments, Merkle
membership, conservation). Staking gets the same treatment next. We ask you to check the
soundness model and parameters, the zero-knowledge argument, the circuit/relation equivalence
argument, and a few protocol-level constructions.

## What exists for you to look at

| Area | Where | Evidence |
|---|---|---|
| Proof engine fork | `zk-backend-m5` (fork of openvm-stark-backend) | 730 tests under `zk`; field-binding mutation sweeps (0 accepted); rank tests and chi-square statistics on full proofs |
| Payment circuits | `payment-air`, `DESIGN.md` | 206 differential cases against the native checker, all agreeing; soundness calculator on the real keys |
| Staking relations | `docs/staking-proposal.md`, `crates/z0-stake` | 14 relation vectors |

## Review items

Legend: **gate** = must be answered before mainnet. "Ours" is the answer we propose.

### A. Soundness model and parameters

Background research for P-1, P-2 and A2 (literature, proven vs conjectured, size effect): [crypto-research-proof-size.md](crypto-research-proof-size.md).

| Id | Question | Where | Ours | |
|---|---|---|---|---|
| A2 | Accept the M-QROM model (quadratic Fiat-Shamir loss, eps_rbr <= 2^-260, unique decoding only, no grinding credit) for a 128-bit post-quantum claim, and the resulting BabyBear^10 with ~1070-1180 WHIR queries? Is the per-layer target enough for knowledge soundness across app/leaf/internal/root recursion? Is a linear-in-T QROM bound available (it would allow BabyBear^6)? | crypto-research-proof-size 4 | yes as stated; no linear bound exists (the quadratic loss is tight), so BabyBear^6 is dropped | gate |
| H | Poseidon2-BabyBear-24 (496-bit output) as the in-circuit Merkle/transcript hash at 128-bit PQ, SHA3-512/SHAKE256 at the root. | - | acceptable | gate |
| PA-3 | The payment circuit's largest AIR has 1,056 interactions, against the 1,000 assumed by the upstream 100-bit parameter set; the calculator on the real keys still gives 100.09 bits. Recheck under the pq128 set. | - | rerun on pq128 keys before activation | gate |
| EST | The estimator terms for masking (`zk_masking_bits`, 302.6 bits at the PQ preset; WHIR at 260.4 stays binding). | - | as computed | gate |
| ZK-1 | Zero grinding bits make the PoW witness fields unbound (malleability, not soundness). Fixed by requiring a zero witness. | - | fixed | review |
| P-1 | M5: may WHIR take its queries in the Johnson (list-decoding) regime at multiplicity m <= 2, on the (unrefereed) O(n) MCA bound, with eps_rbr <= 2^-260 per round? The peer-reviewed BCGM bound fails 260 bits at BabyBear^10. The O(n) bound clears it only at m = 1-2, with 1-7 bits of margin. Proven per-round counts at m = 2: 384/120/71 at rate 1/4, against 384/273/262 under unique decoding; m -> inf has no theorem. With recursion the published proof would be ~0.9-1.0 MB (rate 1/8) or ~0.54-0.6 MB (rate 1/64), against 1.5-1.75 MB. | crypto-research-proof-size 2 | the payment and stake suites of mainnet use list decoding at m = 4, rate 1/4 (`fork-pq128-zk-m5pre-k2-list4`, 261.47 rbr bits on this bound, 238.7 to 241.6 on refereed bounds); every other PQ preset stays in unique decoding | open |
| P-2 | M5: shorter root digests. 48 bytes (SHA3-384) fail our M-QROM binding term (the c*Q^3/2^lambda bound leaves no room for the constant). Proposed: 50-52-byte SHAKE256 outputs at the root, about -10% of the root proof; the inner Poseidon2-24 digests stay at 16 elements. | crypto-research-proof-size 3 | 52 bytes if a shorter digest is wanted; 64 until then | gate |

### B. Zero-knowledge

| Id | Question | Where | Ours | |
|---|---|---|---|---|
| A1 | Is the construction statistically HVZK, and ZK after Fiat-Shamir in the QROM with adaptive statements and repeated proofs: (i) Merkle leaves salted per query group; (ii) Libra-style masking of the zerocheck, stacked-reduction and GKR sumchecks; (iii) vanishing-polynomial blinding of trace extensions; (iv) HVZK-WHIR for the stacked PCS? Which masking degrees are needed? Is it enough that only the root proof is ZK? | - | yes, with M4 (HVZK-WHIR) completing (iv) | gate |
| CR-1 | ZK-GKR: Libra masking of the layer sumchecks, and dropping the upstream `Q_0 != 0` check (charged to the LogUp bound). | - | sound | gate |
| CR-2 | Reducing the two leaf claims to one point with a fresh mu_x (exact: the masked leaf polynomial is linear in x_1). | 13.11 | exact | gate |
| CR-3 | Per-AIR LogUp offsets, uniform subject to their sum; the batch offset folded into the batch mask. | 13.11 | sound | gate |
| CR-4 | Base-field virtual blinding: needs r_0 of full degree, one blinder per claim, an independent rotation blinder. | 13.12 | sound | gate |
| CR-5 | One reserved random block per stacked column hides the stacking openings (only `u` is evaluated). | 13.12 | sound | gate |
| CR-6 | Committed-column masking of the stacked reduction, rho*(R_1E_1 + R_2E_2): full rank shown numerically on full proofs (88/88), not proven in general. | 13.12 | needs a general argument | gate |
| CR-7 | The dense-weight mask term inside the stacked reduction, and the mask-table padding heuristic before M4. | 13.12 | sound after M4 | gate |
| CR-8 | No separate mask-opening term in the estimator after M3.6. | 13.12 | correct | gate |
| CR-9 | QROM Fiat-Shamir for the whole masked protocol; fresh CSPRNG randomness per proof. | 13.12 | conjectured | gate |
| CR-10 | Composition with recursion (M5) and with HVZK-WHIR (M4). | 13.12, 13.13, 13.14 | M4 done; recursion design in 13.14, see CR-14 and CR-15 | gate |
| CR-11 | M4: a committed random column R_w makes the WHIR-batched polynomial g' uniform, so every evaluation-dependent WHIR message is uniform up to public relations; R_w must be independent of R_1, R_2 (whose functionals the stacked-reduction masking reveals). | 13.13 | sound | gate |
| CR-12 | M4: q_0*2^k + 2 fresh random cells at the end of every stacked trace column (capped at half the stacked height) hide the opened codeword symbols, if the opened symbols restricted to those cells have full rank (Vandermonde-type). Shown numerically on full proofs (rank 330 of 334, the 4 left-kernel relations public); below the cap (toy presets) the openings are only partly covered. | 13.13 | needs a general argument | gate |
| CR-13 | M4: cached-main commitments are unsalted and carry no reserved cells, so they are not hidden (preprocessed traces are public by definition). Acceptable only while cached traces carry no witness data, which holds in every current use. | 13.13 | acceptable; we will enforce it for the payment AIRs | gate |
| CR-14 | M5: the published recursion root is a plain (unsalted, unmasked) SHA3-512/SHAKE256 proof whose only witness is the ZK app proof and the statement; zero knowledge of the root follows by simulating the app proof and running the honest root prover. The app proof is never published. | 13.14 | sound given CR-9 | gate |
| CR-15 | M5: soundness of one recursion layer: root soundness at 260 RBR bits plus knowledge soundness of the Fiat-Shamir app proof (extract an accepting app proof, then the payment witness); the in-circuit Poseidon2-24 transcript and Merkle hashing must equal the native ones. | 13.14; A2 | sufficient for one layer | gate |
| CR-16 | Height of the random ZK columns R_1, R_2, R_w. Today each one is a full stacked column, 2^(l_skip + n_stack) rows. With small traces at a large stacked height they nearly double the committed width: lookup 2^20 at stacked 2^22 has about 4 ZK columns next to about 6-7 trace columns, and the zk commitment costs 1.15 s against 0.69 s on the GPU. Could R_1, R_2 (stacked-reduction masking, CR-6) and R_w (WHIR batch masking, CR-11) be shorter? For example, a block of rows zero-padded to the stacked height, sized to the number of functionals each must cover (the stacked-reduction round messages and stacking openings, and the WHIR messages and opened symbols, which are fixed by the parameters). The masking argument would then need the revealed functionals restricted to that block to have full rank, as in CR-12. | 13.12, 13.13, 15.11 | open: proposal, needs your argument before we change the layout | review |
| M4 | HVZK-WHIR itself (hiding opened rows and evaluation-dependent WHIR messages). | - | done: rank/relation test, chi-square statistics, section 6 distinguisher battery (CR-11-13) | gate |

### C. Circuits and relations

| Id | Question | Where | Ours | |
|---|---|---|---|---|
| A3 | Is differential testing plus review against the native Rust checker an acceptable equivalence basis for the dedicated AIRs (no formal relation port)? | payment-air DESIGN 13-16 | yes, with the case list in payment-air | gate |
| D2 | The d2 key binding: accept P2Commit (width 24, rate 8, capacity 16, 16-element output, tag + length IV) as a binding commitment at the PQ target, and confirm the reduction to ML-DSA-87 EUF-CMA (extracting tr, , t^1', sigma). | payment-air DESIGN 10.5 | accept | gate |
| REL | Relation changes: Poseidon2 commitments, nullifiers and trees (7.2 b); the envelope outside the proof (c); d2 or preimage authorization (d). | - | (b) and (d)=d2 adopted for v3 notes; (c) open | gate |
| L-1 | Duplicate note commitments are refused by consensus (a block re-creating a commitment burned funds). | - | fixed | review |

### D. Authorization and composition

| Id | Question | Where | Ours | |
|---|---|---|---|---|
| C | For authorization, does ordinary adaptive straight-line knowledge (not simulation extractability) suffice with recursion? How does it change with a hash-preimage spend key? | brief | sufficient for ML-DSA authorization | gate |
| B1 | The extractor cost U_B(T) inside the reduction to ML-DSA-87 forgery, against the Grover-consistent ceiling; or state the authorization claim in the query model only. | brief | please state the cost | gate |

### E. Staking

| Id | Question | Where | Ours | |
|---|---|---|---|---|
| S-1 | The equivocation tag's single-use hiding of k (a PRF keyed by k while k also appears linearly), modelled with SHA3-512 as a random oracle. Two checkpoints in one epoch reveal k by design. | staking-proposal (P1 relations) | sound in the ROM | gate |
| S-2 | Challenge collision resistance (255-bit, ~2^127). | same | sufficient | gate |
| S-3 | The vote nullifier and exit tag deliberately exclude the bond commitment (bonds sharing k share fate). | same | intended | review |
| S-4 | Slashing mechanics (D8). | staking-proposal 6.2 | proposal | gate |
| P17-P20 | The staking items of the original brief (all open). | brief; staking-proposal section 7 | open | gate (public staking) |
| FIN | Staking-checkpoint finality (S2/P7): session-key votes, public-denomination quorum, fork choice that respects final checkpoints, slash handles; questions C1-C7 (C1: the handover lock before S2c removes the depth rule). | docs/finality-design.md | design adopted for the dev | gate |

### F. Implementation

| Id | Question | Where | Ours | |
|---|---|---|---|---|
| CT | Field arithmetic is not constant time (stake relations and provers). Acceptable for a prover running on the project's machine? | staking-proposal | acceptable for provers; signers use constant-time ML-DSA | review |
| PA-4 | GPU memory holding witness data is zeroed before reuse (`zeroize-on-free`); not covered: memory released at process exit and host copies. | - | wallets enable it; host zeroing in the prover | review |
| AG-1 | Crypto agility: payments now carry a proof-suite id with activation and sunset heights (stake transactions next). | payments.md | done for payments | review |

## How to reproduce

- Engine tests: in the `zk-backend-m5` repository, `cargo test --release` with features none, `hiding-merkle`, `pq128`, `hiding-merkle,pq128`, `zk` (stark-backend, cpu-backend, stark-sdk).
- Payment circuits: the `payment-air` repository, `cargo test --release` (CPU), and the GPU differential bench described in its DESIGN.
- Ledger and node: this repository, `cargo test -p z0-ledger -p z0-node -p z0-wallet`.

## Not in scope yet

The recursion circuit itself (M5; the design and its questions P-1, P-2, CR-14 and CR-15 are above), the final pin sets, private smart contracts and Aegis come later and will get
their own review items.

# Research memo: can z0's published proof get below 1 MB? (P-1, P-2, A2)

Status: 2026-11-30. This memo collects literature and estimates. Every recommendation here stays an
open question in `crypto-review.md`, section A.
No code or parameter was changed. Size figures are model estimates (`zk-backend/bench/m5/size_model.py`
and a re-implementation of the engine's WHIR soundness terms, described in section 5), not
measurements.

## Plain-language summary

* **P-1, Johnson regime for WHIR queries.** The papers prove that the "Johnson" setting is sound.
  The catch is the size of the error term. The fully proven, peer-reviewed bound (BCIKS20 /
  Bordage-Chiesa-Guan-Manzur, CCC 2026) grows with n^2, and with n^2 our BabyBear^10 field
  **cannot** reach the 260-bit round-by-round target: the field-dependent terms fall to about 226-249
  bits. The better bound, which grows with n (Ben-Sasson-Carmon-Habock-Kopparty-Saraf, ECCC
  TR25-169), is fully proven only for plain correlated agreement. WHIR needs the "mutual" form,
  and for that form the improved bound exists only as a proof sketch (BCHKS25 Theorem 4.6, Habock's
  note) and as a 2026 ePrint (Dao-Kominers-Thaler, which says its bounds are machine-checked in Lean).
  The engine's list-decoding mode already uses this better bound. With it, BabyBear^10 reaches 260
  bits with only 1-5 bits of margin, and the root proof falls from about 1.5 MB to about 0.6 MB
  (0.5 MB with 48-byte digests). Our size model's "Johnson" column is about 10-25% too optimistic
  on queries, because it assumes the limiting case (m -> inf), which no proven theorem gives.
  **Recommendation: adopt with cryptographer confirmation** of the O(n) mutual-correlated-agreement
  bound. Do not adopt on the n^2 bound with BabyBear^10. "Up to capacity" has been refuted and is out.
* **P-2, 48-byte digests.** Under NIST's own scale, 384-bit collision resistance is category 4. That
  is far more than 128-bit post-quantum security under any realistic cost model (Bernstein; Chailloux-Naya-Plasencia-Schrottenloher).
  Our own M-QROM model counts 2^128 quantum queries and uses the tight T^3/2^n collision bound. In
  that model **exactly 384 bits (SHA3-384) leaves no room for the constants**. The published bound
  (3*Q^3/2^lambda) is then >= 1, so it proves nothing. 13 BabyBear elements (~402 bits) or >= 50-byte SHA3
  digests clear it. **12 Poseidon2 elements (~371 bits) fail M-QROM** (123.6 bits) but are fine on
  the NIST scale. **Recommendation:** use 50-52-byte digests at the root, not 48. That keeps almost
  all of the saving. For the Poseidon2 inner layer the real limit is the permutation's algebraic
  security, not the output length.
* **A2, linear-in-T QROM bound.** **No.** For round-by-round sound IOPs the quadratic loss in
  the QROM is *tight*, not an artefact of the proof. A Grover search on any round whose "bad
  challenge" event is efficiently checkable gains a factor T^2. This covers WHIR's query phase and
  every Schwartz-Zippel challenge, and it is the multi-round analogue of the proven
  Don-Fehr-Majenz-Schaffner tightness result. So BabyBear^6 cannot be justified by a better QROM
  theorem. It can only come from a *different security definition* (a depth-limited or gate-cost
  model like NIST's MAXDEPTH), and the project lead and the cryptographer would have to choose that
  explicitly. **Don't adopt** the hoped-for linear bound. Remove that option from A2.

What gets the published proof below 1 MB, under the current M-QROM model: **Johnson regime (on the O(n)
MCA bound) + recursion + ~50-byte digests**. Our estimate is 0.5-0.6 MB at rate 1/64 and about
0.85-1.0 MB at a prover-friendly rate of 1/8. Under unique decoding nothing in the model gets below
about 1.28 MB at 260 bits.

---

## 1. What we are asking, in the project's terms

* Model M-QROM: `eps_FS(T) <= c (T+1)^2 eps_rbr`, `T = 2^128` quantum queries,
  so `eps_rbr <= 2^-260`; unique decoding only; no grinding credit; Merkle binding `O(T^3/2^n)`.
* Parameters: BabyBear^10 (309.1 field bits). WHIR queries per round are
  384/273/262/261 (1180 in total) at rate 1/4 and 285/263/261/261 (1070) at rate 1/16, both
  reproduced by the re-implementation in section 5. SHA3-512 Merkle and SHAKE256 transcript at the root; Poseidon2-24
  with 16-element digests inside.
* M5 sizes (`bench/m5/size_model.py`, crypto-review P-1/P-2): root proof ~ 1.51 MB (64-byte
  digests, unique, rate 1/16), 1.28 MB with 48-byte digests; prover-feasible rate <= 1/8: 1.74 /
  1.50 MB. The numbers below come from the size model.

## 2. P-1: may WHIR use the Johnson (list-decoding) regime?

### 2.1 What is proven, by whom

| Result | Statement (regime, error) | Status |
|---|---|---|
| **BCIKS20**: Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, "Proximity Gaps for Reed-Solomon Codes" | Thm 4.1: correlated agreement (CA) up to unique decoding `delta < (1-rho)/2`, exceptional set `a = n` (error `n/|F|` per batched word). Thm 5.1: CA up to the Johnson radius `1-sqrt rho-eta`, with `a = (m+1/2)^7/(3rho^{3/2}) * n^2` (`m = ceil(sqrt rho/(2eta)) >= 3`). Weighted variant (Thm 7.2) used by FRI/STIR/WHIR analyses. | **Proven, peer-reviewed**: FOCS 2020; J. ACM 2023 (ePrint 2020/654). |
| **WHIR**: Arnon, Chiesa, Fenzi, Yogev | Introduces *mutual correlated agreement* (MCA). Proves MCA in the unique-decoding regime (section 4.2, from BCIKS20). Conjectures MCA up to the Johnson bound for RS codes (**Conjecture 4.12**) and, separately, up to capacity. **Theorem 5.2**: round-by-round (RBR) soundness of WHIR, with per-round errors `eps_fold = d*l/|F| + err*`, `eps_out ~ l^2*2^m/|F|`, `eps_shift = (1-delta)^t + l(t+1)/|F|` (l = list size, err* = the MCA error), valid for any delta at which the code has MCA with error err*. | **Peer-reviewed**: EUROCRYPT 2025. ePrint 2024/1586, last revised 2024-11-21 ("improved error bounds in the compiler"). No erratum is posted. See note (a). |
| **BCHKS25**: Ben-Sasson, Carmon, Habock, Kopparty, Saraf, "On Proximity Gaps for Reed-Solomon Codes" | **Thm 1.5** (lines) and **Thm 4.2** (degree-M curves): CA up to Johnson with `a > M*[(2(m+1/2)^5 + 3(m+1/2)gamma rho)/(3rho^{3/2}) * n + (m+1/2)/sqrt rho] = O(m^5 n/rho^{3/2})`, i.e. **O(n) instead of O(n^2)**, zero proximity loss. Thm 1.3/Cor 1.4: unique decoding with `a > eps*n+1`. Thm 4.3/Cor 4.4/Thm 4.5: given-set, weighted and subspace-constrained CA (proofs "obtained by plugging in the improved bounds" into [Sta25, Thm 22] / [Hab24, Thm 3]). **Thm 4.6**: *list (= mutual) correlated agreement* up to Johnson with the same O(n) bound. The paper gives only a **proof outline**, which refers to [Hab25]. | ECCC TR25-169 (2025-11-07), ePrint 2025/2055. **Not peer-reviewed** as far as we could find. Thm 1.5/4.2 have full proofs. Thm 4.6 is sketched. |
| **Habock**, "A note on mutual correlated agreement for Reed-Solomon codes" | Outlines how the Guruswami-Sudan analysis of BCIKS20 extends to MCA ("global" proximity gap) up to Johnson. | ePrint 2025/2110 (2025-11-19). Note, not peer-reviewed. |
| **BCGM**: Bordage, Chiesa, Guan, Manzur, "All Polynomial Generators Preserve Distance with Mutual Correlated Agreement" | **Theorem 5 (CCC version) / Theorem 9.2 (ePrint full version)**: every polynomial generator, including WHIR's powers generator `(1, alpha, ..., alpha^{l-1})`, has MCA for RS codes up to `delta <= 1-sqrt rho(1+1/(2m))`, `m >= 3`, with error `O(m^7 n^2/rho^{3/2} * Sum d_i/|F|)`. That is the BCIKS20 n^2 bound. Answers the WHIR question (Conjecture 4.12) **with the n^2 bound**. | **Peer-reviewed**: CCC 2026 (LIPIcs vol. 383, art. 24). ePrint 2025/2051 (5 revisions, last 2026-05-19). |
| **SWIRL paper** (OpenVM contributors, `openvm.dev/swirl.pdf`) | section 4.2: the list-decoding WHIR term uses BCHKS25 Eq. (13)/Thm 4.5 for batching and cites "MCA ... established in [BCGM26, Thm 9.2] with an error bound obtained from [BCI+20, Thm 5.1]. The proof ... **can be applied directly** with the improved bound from [BCH+25, Thm 4.5]". Cor. 4.2.6: QROM security via [BSCS16, CMS19]. | Engine whitepaper. The "can be applied directly" step is asserted but not written out. |
| **Dao, Kominers, Thaler**, "Reed-Solomon Codes Beyond Johnson: Efficient Decoding and Smaller Cryptographic Proofs" | Among other results: below the Johnson radius, the MCA error improves from `O_rho(n/(q eta^5))` (BCHKS) to `O_rho(n/(q eta^3))` "in every characteristic". The authors state that the bounds and concrete parameters are **formally verified in ArkLib** (Lean). Beyond-Johnson results need large characteristic. | ePrint 2026/2056 (2026-09-16, rev. 2026-11-03). Not peer-reviewed. **The best candidate for a checkable O(n) MCA proof.** We did not read the full text (see note b). |
| **Chiesa, Weissenberg, Yogev, Zheng**, "Affine Combiners for RS Proximity Gaps" | MCA for the combiner `f + (alpha+beta x)g` up to `sqrt rho+eta` with error `O(1/q + n^2/q^2)` (one coordinate of agreement loss). They show scalar combiners have worst-case MCA error `Omega(n/q)`. | ePrint 2026/2863 (2026-11-11). Not peer-reviewed. A different protocol shape (two challenges per fold). Not a drop-in for SWIRL's WHIR. |

**Refuted or negative:**

* *Up-to-capacity* CA and MCA conjectures (BCIKS20 / J.ACM'23, WHIR, DEEP-FRI) are **false**:
  Crites-Stewart, ePrint 2025/2046 (rev. 2025-12-19). BCHKS25 Thm 1.6/Cor 1.7 show that at or
  beyond the Johnson radius `a` must be `>~ n^{2-eps}` for some RS codes (so O(n) needs a gap eta > 0
  below Johnson). Alrabiah-Goyal-Guruswami, arXiv 2611.07607 (2026-11-05), give super-polynomial
  lists slightly beyond Johnson in low characteristic. Kominers-Thaler-Zheng, ePrint 2026/1894, show the 1.5-Johnson bound is tight for general linear codes.
  The SoK ePrint 2026/1367 sums up: Johnson-regime soundness is unaffected.
* Beyond-Johnson positive results (Jeronimo, ECCC TR26-169; DKT 2026/2056) need prime/large
  characteristic and are new. **Out of scope** for z0.

Notes. (a) ePrint PDFs could not be fetched from this environment (bot protection), so the WHIR
theorem numbers come from two citing sources that agree: Theorem 5.2 = RBR soundness (SWIRL
paper section 4.2 and our calculator comments), and Conjecture 4.12 = MCA up to Johnson (BCHKS25 section 4.3).
The cryptographer should check them against ePrint 2024/1586. (b) DKT26 and Habock's note were read
only as abstracts. BCHKS25, BCGM (CCC version) and the SWIRL paper were read in full text.

### 2.2 Proven vs conjectured, precisely

* **Proven and peer-reviewed:** WHIR is RBR sound in the Johnson regime (WHIR Thm 5.2 +
  BCGM Thm 9.2) with MCA error `O(m^7 n^2 / (rho^{3/2}|F|))` per batched word.
* **Proven, not peer-reviewed:** plain CA up to Johnson with O(n) (BCHKS25 Thm 1.5/4.2, full
  proofs). Weighted and subspace variants (Thm 4.3-4.5) are proven by reference to earlier proofs.
* **Proof sketch or unrefereed claim:** **MCA up to Johnson with the O(n) bound** (BCHKS25 Thm
  4.6 outline; Habock 2025/2110; SWIRL's "applies directly"; DKT26 with a formal-verification
  claim). **The engine's `ProximityRegime::ListDecoding` uses this bound**: `calculator.rs`
  `log2_a_bound_bchks25` with "Habock's global extension", error `(l-1)*a/|F|`.
* **False:** anything up to capacity.

### 2.3 Effect on our parameters (BabyBear^10, target 260, no grinding)

Re-implementation of the engine's WHIR terms (section 5). It reproduces the plan's unique-decoding
query counts exactly. Columns: queries per WHIR round, and the minimum of the *field-dependent* WHIR terms (mu batching, fold, OOD, gamma batching), which must also be >= 260.
"O(n)" = BCHKS25-type MCA (what the engine computes); "O(n^2)" = BCIKS20 Thm 5.1 / BCGM Thm 9.2.

| Shape | Unique | Johnson m=1 | Johnson m=2 | Johnson m=3 | field min, O(n) (m=1/2/3) | field min, O(n^2) (m=1/2/3) |
|---|---|---|---|---|---|---|
| App today: H 2^20, rho 1/4, k 4, w 2048 | 384/273/262/261 = 1180 | 627/136/77/53 | 384/120/71/51 = 626 | 335/115/69/50 = 569 | 270.7 / 267.0 / 264.6 | 248.6 / 243.4 / 240.0 |
| App direct: H 2^24, rho 1/8 | 1102 | 509 | 428 | 405 | 265.7 / 262.0 / **259.6** | 242.6 / 237.4 / 234.0 |
| Root: H 2^21, rho 1/64, k 4 | 266/261/261 = 788 | 108/67/49 = 224 | 98/63/46 = 207 | 94/61/46 = 201 | 264.7 / 261.0 / **258.6** | 240.2 / 235.1 / 231.7 |
| Root, prover-feasible: H 2^23, rho 1/8 | 1102 | 509 | 428 | 405 | 266.7 / 263.0 / 260.6 | 244.6 / 239.4 / 236.0 |
| Root: H 2^20, rho 1/16, k 3 | 813 | 369 | 324 | 310 | 272.3 / 268.6 / 266.2 | 248.2 / 243.0 / 239.6 |

Readings:

1. **On the peer-reviewed n^2 bound, BabyBear^10 does not reach 260 in the Johnson regime**:
   the field terms are 12-35 bits short. That would need a larger extension: BabyBear^12 (371
   bits; 12 divides p-1, irreducibility of a binomial not checked), and every extension-field
   operation gets slower.
2. **On the O(n) bound, BabyBear^10 reaches 260 with 1-7 bits of margin** at m = 1-2. Larger m
   (fewer queries) quickly runs out of field bits: m = 3 already fails at the root shape. The PIOP terms
   also pay `log2 L ~ log2((m+1/2)/sqrt rho)` (2-4 bits; SWIRL Thm 4.2.5). The plan's logup term (271.1)
   stays above 260 after that, but the calculator must be rerun on the real root shape.
3. **Query savings** (proven per-query error `sqrt rho(1+1/(2m))`, not `sqrt rho`): 47% (app at rho 1/4,
   with the first round kept in unique decoding, as `SplitUniqueList` allows), 61% (rho 1/8),
   74% (root at rho 1/64). At rho = 1/4 the first round gains nothing for m >= 2. The crypto-review row's
   "260/104/65 instead of 384/273/262" uses the m -> inf limit, which no theorem gives. The proven
   figures are 384/120/71 (m = 2) or 335/115/69 (m = 3, if the field terms allow).
4. **Proof size** (`size_model.py` with the per-query error corrected to m = 2; estimates):

   | Root proof, 2000 column openings | Unique, 64 B | Unique, 48 B | Johnson m=2, 64 B | Johnson m=2, 48 B | (model's m->inf Johnson, 64 B) |
   |---|---|---|---|---|---|
   | 19 M cells, rate free (best rho 1/64) | 1513 KB | 1280 KB | **599 KB** | **514 KB** | 556 KB |
   | 55 M cells, rho <= 1/8 (prover-feasible) | 1743 KB | 1497 KB | **995 KB** | **831 KB** | 856 KB |
   | App 1->2 direct (no recursion) | 3.39 MB | - | 2.54 MB | - | 2.40 MB |

### 2.4 Quantum random-oracle model

The Johnson regime changes only the *IOP* error `eps_rbr`. The BCS/Fiat-Shamir lifting (CMS19;
SWIRL Cor. 4.2.6) is generic over RBR-sound IOPs. So the Johnson-regime bound holds in the QROM
with **the same quadratic loss and no extra loss** (`Q^2*eps_rbr + O(Q^3/2^lambda)`). Two points need the
cryptographer:

* **Knowledge soundness.** RBR *knowledge* soundness in the list regime needs an efficient
  list decoder inside the extractor. Guruswami-Sudan runs in polynomial time up to the Johnson radius,
  but not beyond it, which is one more reason to stop at Johnson. The extractor's cost (GS decoding of
  length-2^27 words) enters B1 (`U_B(T)`).
* **Which theorem covers BCS knowledge in the QROM.** CMS19 proves QROM *soundness* for BCS of
  RBR-sound IOPs, and proof of knowledge for Micali's construction. SWIRL Cor. 4.2.6 claims
  *knowledge* soundness, citing [BSCS16, CMS19, Blo23]. Chiesa-Di-Hu-Zheng (ePrint 2025/2166)
  show that classical RBR security implies post-quantum state-restoration security, with a
  straight-line quantum extraction notion for the extended BCS transform. That is probably the right
  citation for CR-15. Not checked in full.

### 2.5 Recommendation and question

**Adopt with cryptographer confirmation**, on the O(n) MCA bound only, with m  in  {1, 2}
chosen per round. Keep `SplitUniqueList` (unique in the first round at rho = 1/4). Keep the estimator
refusing any shape whose field terms fall below 260. Do not adopt on the n^2 bound with BabyBear^10.
Do not use the size model's m -> inf column for commitments.

> **Question P-1 for the cryptographer.** WHIR (EUROCRYPT 2025, Thm 5.2) is RBR sound for any delta
> at which RS codes have mutual correlated agreement. Do you accept, for RS codes over
> BabyBear^10 with smooth domains of size up to 2^27 and delta = 1 - sqrt rho(1 + 1/(2m)), m  in  {1,2}, an MCA
> error of `(l-1)*a/|F|` with `a` from BCHKS25 Thm 1.5 / Eq. (13) (the O(m^5 n / rho^{3/2}) bound),
> justified by BCHKS25 Thm 4.6 (outline), Habock ePrint 2025/2110, and Dao-Kominers-Thaler ePrint
> 2026/2056 (ArkLib-verified)? If only the peer-reviewed BCGM (CCC 2026, Thm 9.2) n^2 bound is
> acceptable, we keep unique decoding or move to a larger extension field. Please also confirm the
> per-round list sizes `l <= (m+1/2)/sqrt rho` and that the `l` factors on the PIOP terms (SWIRL
> Thm 4.2.5) are the only other change.

## 3. P-2: 48-byte (384-bit) digests

### 3.1 Generic bounds

* **Query model (what M-QROM uses).** BHT (Brassard-Hoyer-Tapp 1998) finds collisions in
  `O(2^{n/3})` quantum queries. Zhandry (QIC 2015, "A note on the quantum collision and set
  equality problems") proves this optimal: success `O(q^3/2^n)`. In BCS, the Merkle and transcript term is
  `O(t^3/2^lambda)` (CMS19). SWIRL Cor. 4.2.6 states it as `Q*3(Q^2+1)/2^{lambda_fs}` against quantum
  adversaries. With `Q = 2^128`: `n = 384` gives a bound of ~ 3, i.e. **nothing**. 402 bits (13 BabyBear
  elements) give ~ 2^-16. 400 bits (50 bytes) ~ 2^-14. 416 bits (52 bytes) ~ 2^-30. 512 bits ~ 2^-126.
* **Cost models.** Bernstein ("Cost analysis of hash collisions: will quantum computers make
  SHARCS obsolete?", SHARCS 2009) argues that once hardware and communication costs are counted,
  BHT does not beat classical parallel rho (~ 2^{n/2}). Chailloux-Naya-Plasencia-Schrottenloher
  (ASIACRYPT 2017) give time `2^{2n/5}` with `O(n)` qubits and `2^{n/5}` classical memory. Jaques-Schanck (CRYPTO 2019) find
  quantum claw/collision finding no better than classical van Oorschot-Wiener in a realistic RAM
  model. For n = 384 that is >= 2^153 (CNS17), and ~ 2^192 classically.
* **NIST.** PQC categories: 2 = collision on SHA-256/SHA3-256, 4 = collision on SHA-384/SHA3-384
  (category 1 = AES-128 key search, 5 = AES-256). By NIST's yardstick a 256-bit digest already
  exceeds category 1, and 384 bits is category 4.

### 3.2 Poseidon2-24 over BabyBear (31-bit elements, 30.91 bits each)

| Output | Bits | n/3 (M-QROM) | NIST-style generic |
|---|---|---|---|
| 16 elements (today) | 494.5 | 164.8 | >> cat 5 |
| 13 elements (P-2 proposal) | 401.8 | 133.9 | >> cat 4 |
| 12 elements | 370.9 | **123.6 (fails M-QROM)** | ~ 2^185 classical |

Caveats that matter more than output length:

* **Algebraic security caps the claim.** Poseidon2 round numbers are chosen for a classical
  security level (128 bits for the standard BabyBear instances), and its algebraic attacks
  (Grobner, resultants, CICO) are unrelated to the output length. Recent work keeps cutting into the margin:
  Merz-Rodriguez Garcia "Skipping Class" (ePrint 2026/306: Poseidon2's non-MDS internal matrix
  enables round skipping; a 2^106 improvement for algebraic collisions on one 128-bit set, still within the
  claimed margin); Bak-Jazeron (ePrint 2026/150: CICO for small-field Poseidon2 bounty
  instances); Grassi-Koschatko-Rechberger (TOSC 2025). The Ethereum Foundation initiative has
  moved its focus to Poseidon1 for this reason. A "134-bit quantum" claim for 13 elements is
  therefore generic-model only. No quantum algebraic cryptanalysis exists, and none is needed to
  see that the classical design level (128) is the real ceiling.
* **Compression mode.** 2 x 12 = 24 fits one width-24 permutation in truncated-permutation
  compression, which is the efficiency reason to want 12. 13 or 16 need sponge compression (4
  permutations at rate 8 either way). So 13 instead of 16 saves bytes, not permutations.
* The Poseidon2 digests sit in **inner** proofs, which are never published (root-only
  publication). Their size affects prover and recursion cost, not the published size.

### 3.3 Effect on size

Root proof (size model): 64 -> 48-byte digests saves 233 KB under unique decoding (1513 -> 1280
KB) and 85 KB in the Johnson regime at m = 2 (599 -> 514 KB). By linear interpolation, 52-byte
digests give about 1338 KB (unique) and about 535 KB (Johnson, m = 2). 50 bytes gives about 525 KB.

### 3.4 Recommendation and question

* Root (SHA3/SHAKE): **don't adopt 48 bytes under M-QROM; adopt 50-52 bytes** (SHAKE256 output, or
  SHA3-512 truncated; both are random oracles in the same model). That keeps about 75% of the saving.
  48 bytes is enough only if the cryptographer accepts a cost-model statement (NIST category 4) for
  the binding term.
* Inner (Poseidon2-24): 13 elements are acceptable in the generic model (**adopt with cryptographer
  confirmation**). 12 elements fail M-QROM. 16 elements buy nothing beyond the permutation's 128-bit algebraic level.

> **Question P-2.** (i) In M-QROM (Q = 2^128 quantum queries), is the BCS binding term
> `c*Q^3/2^lambda` with the CMS19/SWIRL constant the right bound, so that lambda >= 400 is needed (SHA3-384 too
> short by the constant)? Or do you accept 384 bits by a cost-model argument (NIST category 4)?
> (ii) For Poseidon2-BabyBear-24, given that the permutation is designed for 128-bit classical
> algebraic security, what security level may we state for 13- versus 16-element outputs, and
> is the round count adequate after ePrint 2026/306?

## 4. A2: is a linear-in-T (tight) QROM bound available?

### 4.1 What is proven

* **Classical ROM:** BCS (Ben-Sasson-Chiesa-Spooner, TCC 2016) and the state-restoration /
  RBR analyses (Canetti et al. STOC 2019; Block-Garreta-Katz-Thaler-Tiwari-Zajac, ASIACRYPT 2023,
  ePrint 2023/1071; Chiesa-Yogev, *Building Cryptographic Proofs from Hash Functions*) give
  `T*eps_rbr + O(T^2/2^lambda)`, **linear** in T. This is the plan's M-ROM.
* **QROM:** Chiesa-Manohar-Spooner, "Succinct Arguments in the Quantum Random Oracle Model", TCC
  2019, ePrint 2019/834 (last revised 2020-01-14): BCS of an RBR-sound IOP is sound against t-query
  quantum adversaries with error `O(t^2*eps_rbr + t^3/2^lambda)`. Micali's construction gets the same
  shape, plus zero knowledge and proof of knowledge. SWIRL Cor. 4.2.6 restates it as
  `Q*(Q*eps_rbr + 3(Q^2+1)/2^lambda)`. Chiesa-Di-Hu-Zheng (ePrint 2025/2166) extend it to
  post-quantum state restoration and straight-line extraction, with the same quadratic shape as far
  as the abstract states.
* **Tightness:** Don-Fehr-Majenz-Schaffner (CRYPTO 2019) prove the O(q^2) Fiat-Shamir loss in the
  QROM is **tight up to a factor of about 4**. A Grover attack wins with probability `>= q^2/|C|` (Theorem 3.44 in
  Don's thesis, Leiden 2024). For multi-round Fiat-Shamir, Don-Fehr-Majenz (CRYPTO 2020) show
  `O(q^{2n})` is optimal in general (thesis Thm 3.46). For RBR-sound IOPs the same Grover idea applies round by round. If the
  bad-challenge event of some round is efficiently checkable (a WHIR query set landing inside the
  agreement set of a committed far word, or a sumcheck challenge hitting a root of a known
  difference polynomial), T quantum queries find a bad challenge with probability ~ `T^2*eps_rbr`.
  CMS19's own abstract calls its bounds "tight up to small factors".

### 4.2 What we can claim

* **No linear-in-T QROM bound exists for these IOPs in the query model. One cannot exist,
  because Grover attacks match the quadratic bound.** The plan's assumption 2 (quadratic loss, eps_rbr <= 2^-260 for T =
  2^128) is the correct and essentially tight reading of the literature. BabyBear^6 (M-ROM, 128
  RBR bits) gives about 64 bits against 2^128 quantum queries.
* The only route to fewer bits is a **different security definition**. Example: a depth-bounded
  adversary (NIST's MAXDEPTH). Parallel Grover is optimal at `P*D^2` (Zalka 1999), so with total work
  T = P*D and depth D the success is ~ `T*D*eps_rbr`. MAXDEPTH = 2^64 and T = 2^128 would need eps_rbr ~ 2^-192.
  Under that kind of model, the size model's "190-bit" rows (root ~ 450 KB, Johnson, 64-byte digests) become
  relevant. No published FS/BCS theorem is stated in a depth-bounded model, so this is a policy
  choice plus an argument (cryptographer), not a citation.

### 4.3 Recommendation and question

**Don't adopt** a linear-in-T bound. Remove "BabyBear^6 with a linear bound" from A2, or recast it
as the cost-model question below. Keep M-QROM as stated.

> **Question A2 (revised).** (i) Do you agree that the CMS19 bound `O(T^2*eps_rbr + T^3/2^lambda)` is
> tight for SWIRL/WHIR (Grover on efficiently checkable bad-challenge events), so 260 RBR bits are
> needed for 2^128 quantum queries? (ii) Which theorem do you accept for *knowledge* soundness of BCS
> in the QROM (CMS19, Chiesa-Di-Hu-Zheng 2025/2166, or other), and with what extractor cost for B1?
> (iii) Would you sign a 128-bit PQ claim stated in a depth-bounded model (e.g. MAXDEPTH 2^64,
> eps_rbr <= 2^-192), and how would you phrase it?

## 5. Method and reproducibility

* Papers read in full text: BCHKS25 (ECCC TR25-169), BCGM (CCC 2026 version), SWIRL whitepaper,
  and the relevant chapter of Don's thesis. Abstract or metadata only: WHIR, Habock 2025/2110, DKT 2026/2056,
  CWYZ 2026/2863, Crites-Stewart 2025/2046, CMS19, CDHZ 2025/2166, the Poseidon2 attack papers. ePrint PDFs
  were blocked by bot protection in this environment and were not worked around.
* Field-term table (section 2.3): a Python re-implementation of
  `zk-backend/crates/stark-backend/src/soundness/calculator.rs` WHIR terms (mu batching, fold =
  sumcheck + proximity gap, query + gamma batching, OOD; no grinding; 309.1 field bits). It adds the
  BCIKS20 Thm 5.1 bound as an alternative. It reproduces the plan's unique-decoding counts (1180
  at rho = 1/4, 1070 at rho = 1/16). Size table: `bench/m5/size_model.py` with `q_johnson` replaced by
  `260 / -log2(sqrt rho(1+1/(2m)))`, m = 2. Both are estimates. The authoritative numbers must come from
  `SoundnessCalculator` on the real root shape (feature `soundness-bchks25-optimized` gives
  tighter `a`).

## 6. References

* BCIKS20: Ben-Sasson, Carmon, Ishai, Kopparty, Saraf. Proximity Gaps for Reed-Solomon Codes. FOCS 2020; J. ACM 70(5), 2023; ePrint 2020/654.
* ACFY: Arnon, Chiesa, Fenzi, Yogev. WHIR: Reed-Solomon Proximity Testing with Super-Fast Verification. EUROCRYPT 2025; ePrint 2024/1586.
* BCHKS25: Ben-Sasson, Carmon, Habock, Kopparty, Saraf. On Proximity Gaps for Reed-Solomon Codes. ECCC TR25-169 (2025-11-07); ePrint 2025/2055.
* Habock. A note on mutual correlated agreement for Reed-Solomon codes. ePrint 2025/2110.
* BCGM: Bordage, Chiesa, Guan, Manzur. All Polynomial Generators Preserve Distance with Mutual Correlated Agreement. CCC 2026, LIPIcs 383:24; ePrint 2025/2051.
* DKT: Dao, Kominers, Thaler. Reed-Solomon Codes Beyond Johnson: Efficient Decoding and Smaller Cryptographic Proofs. ePrint 2026/2056.
* CWYZ: Chiesa, Weissenberg, Yogev, Zheng. Affine Combiners for Reed-Solomon Proximity Gaps. ePrint 2026/2863.
* Crites, Stewart. On Reed-Solomon Proximity Gaps Conjectures. ePrint 2025/2046.
* Alrabiah, Goyal, Guruswami. Combinatorial limitations of list-decoding Reed-Solomon codes. arXiv 2611.07607.
* Kominers, Thaler, Zheng. The One-and-a-Half Johnson Bound Is Tight for Proximity Gaps of General Linear Codes. ePrint 2026/1894.
* Jeronimo. Algorithmic List Decoding at Capacity and Optimal Proximity Gaps for RS Codes. ECCC TR26-169.
* Skatharoudis. SoK: Hash-Based Polynomial Commitments and Low-Degree Tests. ePrint 2026/1367.
* OpenVM contributors. SWIRL: Stacked WHIR with Interaction Reductions via LogUp. openvm.dev/swirl.pdf (section 4.2, Cor. 4.2.6).
* CMS19: Chiesa, Manohar, Spooner. Succinct Arguments in the Quantum Random Oracle Model. TCC 2019; ePrint 2019/834.
* CDHZ: Chiesa, Di, Hu, Zheng. How to Prove Post-Quantum Security for Succinct Non-Interactive Reductions. ePrint 2025/2166.
* DFMS19: Don, Fehr, Majenz, Schaffner. Security of the Fiat-Shamir Transformation in the QROM. CRYPTO 2019. DFM20: The Measure-and-Reprogram Technique 2.0. CRYPTO 2020. Don, PhD thesis, Leiden 2024 (section 3.8).
* BCS16: Ben-Sasson, Chiesa, Spooner. Interactive Oracle Proofs. TCC 2016-B. BGKTTZ23: Block et al. Fiat-Shamir Security of FRI and Related SNARKs. ASIACRYPT 2023; ePrint 2023/1071.
* BHT98: Brassard, Hoyer, Tapp. Quantum cryptanalysis of hash and claw-free functions. LATIN 1998. Zhandry. A note on the quantum collision and set equality problems. QIC 15, 2015.
* Bernstein. Cost analysis of hash collisions: will quantum computers make SHARCS obsolete? SHARCS 2009. Chailloux, Naya-Plasencia, Schrottenloher. An efficient quantum collision search algorithm. ASIACRYPT 2017. Jaques, Schanck. Quantum cryptanalysis in the RAM model. CRYPTO 2019. Zalka. Grover's quantum searching algorithm is optimal. PRA 60, 1999.
* NIST. Submission requirements and evaluation criteria for the PQC standardization process (2016), security categories 1-5.
* Poseidon2: Merz, Rodriguez Garcia, ePrint 2026/306; Bak, Jazeron, ePrint 2026/150; Grassi, Koschatko, Rechberger, ePrint 2025/954 (TOSC 2025).

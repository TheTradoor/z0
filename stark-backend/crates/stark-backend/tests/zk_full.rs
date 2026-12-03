//! z0 fork, ZK milestone 3.4 (feature `zk`): the masked protocol on full proofs.
//!
//! * completeness: full proofs of the backend's test AIRs (interactions, preprocessed, cached,
//!   mixtures, heights below/at/above `l_skip`) prove and verify on the default configuration
//!   (BabyBear^4) and the PQ configurations (BabyBear^10 with Poseidon2-24 and with SHA3/SHAKE),
//!   on the reference engine, also through the codec (the CPU engine runs the shared backend
//!   suites under this feature: `cpu-backend/tests/{integration,pq128_suite}.rs`);
//! * soundness smoke: a witness with a nonzero LogUp sum is refused; tampered ZK fields are
//!   refused (the exhaustive sweep is `tests/field_binding.rs`, which covers the ZK section under
//!   this feature);
//! * exact rank (honest verifier, fixed coins): the revealed batch-constraint, stacked-reduction
//!   and per-AIR LogUp messages are an affine image of the mask vector of full rank, so with a
//!   uniform mask they are uniform whatever the witness;
//! * statistics on full-proof transcripts (fixed coins): revealed ZK-GKR, per-AIR, batch and
//!   stacked messages are uniform and do not depend on the witness (two witnesses of the same
//!   statement); the unmasked control (zero masks) is detected.
//!
//! Column openings (blinded, M3.5) and stacking openings (reserved random cells, M3.5) are in the
//! rank and statistics tests. Not hidden and not tested: PCS openings (M4, HVZK-WHIR).
//!
//! Run: `cargo test --release -p openvm-stark-backend --features zk,openvm-stark-sdk/zk --test zk_full`
#![cfg(feature = "zk")]

use openvm_stark_backend::{
    any_air_arc_vec,
    keygen::types::MultiStarkProvingKey,
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, PrimeField64},
    p3_matrix::dense::RowMajorMatrix,
    proof::Proof,
    prover::{
        AirProvingContext, ColMajorMatrix, Coordinator, CpuColMajorBackend, DeviceDataTransporter,
        MatrixDimensions, Prover, ProvingContext, ReferenceDevice,
    },
    test_utils::{
        default_test_params_small, dummy_airs::interaction::dummy_interaction_air::DummyInteractionAir,
        test_system_params_small, CachedFixture11, FibFixture, InteractionsFixture11, MixtureFixture,
        PreprocessedFibFixture, TestFixture,
    },
    zk::protocol::{test_hooks, ZkLayout, ZkTraceShape},
    AirRef, FiatShamirTranscript, StarkEngine, StarkProtocolConfig, SystemParams,
};
use openvm_stark_sdk::config::{
    baby_bear_poseidon2::{BabyBearPoseidon2RefEngine, DuplexSponge},
    pq::{pq_app_params, Pq128InnerConfig, Pq128RootConfig, PqRefEngine},
};

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn layout_of<SC: StarkProtocolConfig>(
    params: &SystemParams,
    pk: &MultiStarkProvingKey<SC>,
    ctx: &ProvingContext<CpuColMajorBackend<SC>>,
) -> ZkLayout {
    let mut present: Vec<(usize, usize)> = ctx
        .per_trace
        .iter()
        .map(|(air, t)| (*air, t.common_main.height().trailing_zeros() as usize))
        .collect();
    present.sort_by_key(|&(air, lh)| (std::cmp::Reverse(lh), air));
    let traces = present
        .into_iter()
        .map(|(air, lh)| ZkTraceShape::from_vk(&pk.per_air[air].vk, lh))
        .collect();
    ZkLayout::new(params, pk.max_constraint_degree, SC::D_EF, traces)
}

/// Prove, check the ZK section, verify, round-trip through the codec and verify again.
fn roundtrip<E: StarkEngine, Fx: TestFixture<E::SC>>(engine: &E, fx: &Fx) -> Proof<E::SC>
where
    E::SC: openvm_stark_backend::codec::EncodableConfig + openvm_stark_backend::codec::DecodableConfig,
{
    use openvm_stark_backend::codec::Encode;
    let (pk, vk) = fx.keygen(engine);
    let proof = fx.prove(engine, &pk);
    let layout = layout_of(engine.params(), &pk, &fx.generate_proving_ctx());
    assert_eq!(proof.zk.gkr_steps.len(), layout.gkr_layers, "one ZK-GKR step per layer");
    assert!(proof.gkr_proof.claims_per_layer.is_empty() && proof.gkr_proof.sumcheck_polys.is_empty());
    engine.verify(&vk, &proof).expect("zk proof verifies");
    let bytes = proof.encode_to_vec().unwrap();
    let decoded = Proof::<E::SC>::decode_from_bytes_using_vk(&vk.inner, &bytes).expect("decode");
    assert_eq!(decoded, proof, "codec round trip");
    engine.verify(&vk, &decoded).expect("decoded proof verifies");
    proof
}

fn completeness_suite<E: StarkEngine>(engine: &E)
where
    E::SC: openvm_stark_backend::codec::EncodableConfig + openvm_stark_backend::codec::DecodableConfig,
{
    let cfg = engine.config().clone();
    for log_h in [0usize, 1, 2, 3, 5] {
        roundtrip(engine, &FibFixture::new(0, 1, 1 << log_h));
    }
    roundtrip(engine, &InteractionsFixture11);
    roundtrip(engine, &CachedFixture11::new(cfg.clone()));
    roundtrip(engine, &PreprocessedFibFixture::new(0, 1, vec![true, false, true, true, false, true, false, true]));
    roundtrip(engine, &PreprocessedFibFixture::new(0, 1, vec![true, false]));
    for log_h in [1usize, 2, 4, 5] {
        roundtrip(engine, &MixtureFixture::standard(log_h, cfg.clone()));
    }
    roundtrip(engine, &FibFixture::new_with_num_airs(0, 1, 16, 3).with_empty_air_indices(vec![1]));
    roundtrip(engine, &PermFixture::new(4, 5, false));
}

// ---------------------------------------------------------------------------------------------
// A two-witness statement: a sender/receiver pair with the same message multiset (no public
// values, fixed heights) plus a Fibonacci AIR. Witness B permutes the sender rows.
// ---------------------------------------------------------------------------------------------

struct PermFixture {
    rows: Vec<(u32, u32)>,
    log_h: usize,
    permuted: bool,
}

impl PermFixture {
    fn new(log_h: usize, seed: u64, permuted: bool) -> Self {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % 1_000_000) as u32
        };
        let rows = (0..1usize << log_h).map(|_| (next() % 7 + 1, next())).collect();
        Self { rows, log_h, permuted }
    }
}

impl<SC: StarkProtocolConfig> TestFixture<SC> for PermFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let mut v: Vec<AirRef<SC>> = any_air_arc_vec!(
            DummyInteractionAir::new(1, true, 0),
            DummyInteractionAir::new(1, false, 0)
        );
        v.extend(<FibFixture as TestFixture<SC>>::airs(&FibFixture::new(0, 1, 1 << self.log_h)));
        v
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let mut sender = self.rows.clone();
        if self.permuted {
            sender.reverse();
            sender.rotate_left(1);
        }
        let mat = |rows: &[(u32, u32)]| {
            let vals = rows
                .iter()
                .flat_map(|&(c, v)| [SC::F::from_u32(c), SC::F::from_u32(v)])
                .collect();
            ColMajorMatrix::from_row_major(&RowMajorMatrix::new(vals, 2))
        };
        let fib = <FibFixture as TestFixture<SC>>::generate_proving_ctx(&FibFixture::new(0, 1, 1 << self.log_h));
        let fib_ctx = fib.per_trace.into_iter().next().unwrap().1;
        ProvingContext::new(vec![
            (0, AirProvingContext::simple_no_pis(mat(&sender))),
            (1, AirProvingContext::simple_no_pis(mat(&self.rows))),
            (2, fib_ctx),
        ])
    }
}

/// An unbalanced bus (nonzero LogUp sum): the ZK prover must refuse.
struct UnbalancedFixture;

impl<SC: StarkProtocolConfig> TestFixture<SC> for UnbalancedFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        any_air_arc_vec!(DummyInteractionAir::new(1, true, 0), DummyInteractionAir::new(1, false, 0))
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let m = |v: [u32; 8]| {
            ColMajorMatrix::from_row_major(&RowMajorMatrix::new(v.into_iter().map(SC::F::from_u32).collect(), 2))
        };
        ProvingContext::new(vec![
            (0, AirProvingContext::simple_no_pis(m([1, 5, 1, 6, 1, 7, 1, 8]))),
            (1, AirProvingContext::simple_no_pis(m([1, 5, 1, 6, 1, 7, 1, 9]))),
        ])
    }
}

// ---------------------------------------------------------------------------------------------
// 1. Completeness on full proofs
// ---------------------------------------------------------------------------------------------

#[test]
fn zk_full_proofs_default_config_reference_engine() {
    completeness_suite(&BabyBearPoseidon2RefEngine::<DuplexSponge>::new(default_test_params_small()));
}

#[test]
fn zk_full_proofs_pq_inner_reference_engine() {
    completeness_suite(&PqRefEngine::<Pq128InnerConfig>::new(default_test_params_small()));
}

#[test]
fn zk_full_proofs_pq_root_reference_engine() {
    completeness_suite(&PqRefEngine::<Pq128RootConfig>::new(default_test_params_small()));
}

/// The real PQ app preset (919 WHIR queries, zero grinding), one mixture proof per engine, with
/// the proof-size breakdown of the ZK section.
#[test]
fn zk_full_proof_pq_app_preset() {
    use openvm_stark_backend::codec::Encode;
    let params = pq_app_params(12).unwrap();
    let engine = PqRefEngine::<Pq128InnerConfig>::new(params);
    let fx = MixtureFixture::standard(5, engine.config().clone());
    let proof = roundtrip(&engine, &fx);
    let total = proof.encode_to_vec().unwrap().len();
    let zk = proof.zk.encode_to_vec().unwrap().len();
    eprintln!("pq app preset (log h 12), mixture: proof {total} bytes, ZK section {zk}");
}

// ---------------------------------------------------------------------------------------------
// 2. Soundness smoke
// ---------------------------------------------------------------------------------------------

#[test]
fn zk_prover_refuses_nonzero_logup_sum() {
    let engine = PqRefEngine::<Pq128InnerConfig>::new(default_test_params_small());
    let fx = UnbalancedFixture;
    let (pk, _vk) = fx.keygen(&engine);
    let ctx = fx.generate_proving_ctx();
    let device = engine.device();
    let d_pk = device.transport_pk_to_device(&pk);
    let d_ctx = device.transport_proving_ctx_to_device(&ctx);
    let mut prover = engine.prover();
    let err = prover.prove(&d_pk, d_ctx).expect_err("nonzero LogUp sum must be refused");
    assert!(format!("{err:?}").contains("not zero"), "{err:?}");
}

#[test]
fn zk_tampered_sections_are_rejected() {
    type EF = <Pq128InnerConfig as StarkProtocolConfig>::EF;
    let engine = PqRefEngine::<Pq128InnerConfig>::new(default_test_params_small());
    let fx = MixtureFixture::standard(4, engine.config().clone());
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).unwrap();
    let mut n = 0;
    let mut bad = |f: &dyn Fn(&mut Proof<Pq128InnerConfig>)| {
        let mut p = proof.clone();
        f(&mut p);
        assert_ne!(p, proof);
        assert!(engine.verify(&vk, &p).is_err(), "tamper #{n} accepted");
        n += 1;
    };
    bad(&|p| p.zk.batch_mask_sum += EF::ONE);
    bad(&|p| p.zk.batch_mask_eval += EF::ONE);
    bad(&|p| p.zk.stack_mask_sum += EF::ONE);
    bad(&|p| p.batch_constraint_proof.column_openings[0][0][0] += EF::ONE);
    // the ZK columns' stacking openings (last entries of the common-main commitment)
    bad(&|p| *p.stacking_proof.stacking_openings[0].last_mut().unwrap() += EF::ONE);
    bad(&|p| p.stacking_proof.stacking_openings[0][0] += EF::ONE);
    bad(&|p| p.zk.gkr_steps[0].claims[0] += EF::ONE);
    bad(&|p| p.zk.gkr_steps[1].round_polys[0][0] += EF::ONE);
    bad(&|p| { let n = p.zk.gkr_steps.len(); p.zk.gkr_steps[n - 1].claims[3] += EF::ONE });
    bad(&|p| p.zk.gkr_steps[2].mask_sum += EF::ONE);
    bad(&|p| p.zk.gkr_steps[2].mask_eval += EF::ONE);
    bad(&|p| p.zk.gkr_steps.pop().map(|_| ()).unwrap());
    bad(&|p| p.common_main_commit[0] += <Pq128InnerConfig as StarkProtocolConfig>::F::ONE);
    bad(&|p| p.stacking_proof.sumcheck_round_polys[0][1] += EF::ONE);
    bad(&|p| p.gkr_proof.q0_claim = EF::ONE);
    bad(&|p| p.batch_constraint_proof.numerator_term_per_air[0] += EF::ONE);
    bad(&|p| p.batch_constraint_proof.univariate_round_coeffs[1] += EF::ONE);
    bad(&|p| p.stacking_proof.univariate_round_coeffs[0] += EF::ONE);
    // A plain (non-ZK) GKR layer claim is refused by the ZK verifier.
    let some_claims = proof.zk.gkr_steps[0].claims.clone();
    bad(&|p| {
        p.gkr_proof.claims_per_layer.push(openvm_stark_backend::proof::GkrLayerClaims {
            p_xi_0: some_claims[0],
            p_xi_1: some_claims[0],
            q_xi_0: some_claims[1],
            q_xi_1: some_claims[1],
        })
    });
}

// ---------------------------------------------------------------------------------------------
// 3. Honest-verifier tests with fixed coins
// ---------------------------------------------------------------------------------------------

/// Verifier coins fixed in advance (honest-verifier setting): observations are ignored and the
/// challenges are a fixed pseudorandom sequence. Proofs made with it are not meant to verify.
#[derive(Clone)]
struct FixedCoins {
    state: u64,
}

impl FixedCoins {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }
}

impl<SC: StarkProtocolConfig> FiatShamirTranscript<SC> for FixedCoins {
    fn observe(&mut self, _: SC::F) {}

    fn observe_commit(&mut self, _: SC::Digest) {}

    fn sample(&mut self) -> SC::F {
        loop {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let v = z >> 33; // 31 bits
            if v < SC::F::ORDER_U64 {
                return SC::F::from_u64(v);
            }
        }
    }
}

type SCI = Pq128InnerConfig;
type EFI = <SCI as StarkProtocolConfig>::EF;
type FI = <SCI as StarkProtocolConfig>::F;

/// Zero-grinding toy parameters (fixed coins cannot grind).
fn hvzk_params() -> SystemParams {
    let mut p = test_system_params_small(2, 6, 3);
    p.logup.pow_bits = 0;
    p.whir.mu_pow_bits = 0;
    p.whir.folding_pow_bits = 0;
    p.whir.query_phase_pow_bits = 0;
    p
}

/// One proof with fixed coins (the masks come from the test hooks / the CSPRNG).
fn prove_fixed_coins(params: &SystemParams, fx: &PermFixture, pk: &MultiStarkProvingKey<SCI>) -> Proof<SCI> {
    let engine = PqRefEngine::<SCI>::new(params.clone());
    let device = ReferenceDevice::new(engine.config().clone());
    let d_pk = device.transport_pk_to_device(pk);
    let d_ctx = device.transport_proving_ctx_to_device(&<PermFixture as TestFixture<SCI>>::generate_proving_ctx(fx));
    let mut c = Coordinator::<SCI, CpuColMajorBackend<SCI>, _, _>::new(
        CpuColMajorBackend::new(),
        device,
        FixedCoins::new(7),
    );
    c.prove(&d_pk, d_ctx).unwrap()
}

/// The revealed values that are affine in the ZK randomness for fixed coins and fixed blinders:
/// per-AIR LogUp terms (all but the last pair, fixed by the masked GKR claims), every
/// batch-constraint and stacked-reduction message, and every stacking opening but the last (the
/// stacked final check is one linear relation among these). `G`, `g*(r)` are excluded (functions
/// of the others); column openings are constant for fixed blinders (their uniformity comes from
/// the blinders and is tested statistically).
fn affine_coords(p: &Proof<SCI>) -> Vec<EFI> {
    let b = &p.batch_constraint_proof;
    let t = b.numerator_term_per_air.len();
    let mut v = Vec::new();
    v.extend_from_slice(&b.numerator_term_per_air[..t - 1]);
    v.extend_from_slice(&b.denominator_term_per_air[..t - 1]);
    v.extend_from_slice(&b.univariate_round_coeffs);
    v.extend(b.sumcheck_round_polys.iter().flatten());
    let s = &p.stacking_proof;
    v.extend_from_slice(&s.univariate_round_coeffs);
    v.extend(s.sumcheck_round_polys.iter().flatten());
    let open: Vec<EFI> = s.stacking_openings.iter().flatten().copied().collect();
    v.extend_from_slice(&open[..open.len() - 1]);
    // M4: the WHIR messages (functions of the batched polynomial, uniform through R_w) and the
    // initial-round opened rows of the common main (covered by the reserved cells), first two
    // queries.
    let w = &p.whir_proof;
    v.extend(w.whir_sumcheck_polys.iter().flatten());
    v.extend_from_slice(&w.ood_values);
    v.extend_from_slice(&w.final_poly);
    for q in w.initial_round_opened_rows[0].iter().take(2) {
        v.extend(q.iter().flatten().map(|&x| EFI::from(x)));
    }
    v
}

/// All revealed masked values, including ZK-GKR and the column openings (not affine in the
/// randomness: layer claims are products of masked columns, round 0 is polynomial in the
/// blinders).
fn all_masked_coords(p: &Proof<SCI>) -> Vec<EFI> {
    let mut v = Vec::new();
    for s in &p.zk.gkr_steps {
        v.push(s.mask_sum);
        v.extend(s.round_polys.iter().flatten());
        v.extend_from_slice(&s.claims);
    }
    v.extend(p.batch_constraint_proof.column_openings.iter().flatten().flatten());
    v.extend(affine_coords(p));
    v
}

/// Full-proof rank check: for fixed coins, a fixed witness and fixed blinders, the affine
/// coordinates are `A m + b` in the remaining ZK randomness `m` (masks, `R` columns, reserved
/// cells). The left kernel of `A` are the linear relations among the revealed values (e.g. the
/// first WHIR sumcheck messages lie in `eq(X, u) * linear` given the claim); each must be public,
/// i.e. `y^T b` is the same for two witnesses of one statement. Then the revealed values are
/// uniform on an affine subspace fixed by the statement (exact linear algebra over BabyBear^10).
#[test]
fn zk_full_proof_masked_messages_have_full_rank() {
    let params = hvzk_params();
    let engine = PqRefEngine::<SCI>::new(params.clone());
    let fx = PermFixture::new(4, 11, false);
    let (pk, _) = <PermFixture as TestFixture<SCI>>::keygen(&fx, &engine);
    let layout = layout_of(&params, &pk, &<PermFixture as TestFixture<SCI>>::generate_proving_ctx(&fx));
    assert!(layout.openings_fully_hidden(), "test geometry must reserve the full M4 block");
    test_hooks::set_fixed_blinders(Some(99));
    test_hooks::set_zero_masks(true);
    let base = affine_coords(&prove_fixed_coins(&params, &fx, &pk));
    test_hooks::set_zero_masks(false);
    let m = base.len();
    let mut cols: Vec<Vec<EFI>> = Vec::new();
    for seed in 0..(m + 4) as u64 {
        test_hooks::set_mask_seed(Some(1000 + seed));
        let c = affine_coords(&prove_fixed_coins(&params, &fx, &pk));
        cols.push(c.iter().zip(&base).map(|(&a, &b)| a - b).collect());
    }
    // Affinity: doubling the randomness doubles the deviation.
    test_hooks::set_mask_seed(Some(1000));
    test_hooks::set_mask_scale(2);
    let c2 = affine_coords(&prove_fixed_coins(&params, &fx, &pk));
    test_hooks::set_mask_scale(1);
    test_hooks::set_mask_seed(None);
    test_hooks::set_fixed_blinders(None);
    let two = EFI::from_u32(2);
    for k in 0..m {
        assert_eq!(c2[k] - base[k], two * cols[0][k], "affine in the ZK randomness (coordinate {k})");
    }
    // Witness B (same statement), zero randomness, same fixed blinders.
    let fb = PermFixture::new(4, 11, true);
    test_hooks::set_fixed_blinders(Some(99));
    test_hooks::set_zero_masks(true);
    let base_b = affine_coords(&prove_fixed_coins(&params, &fb, &pk));
    test_hooks::set_zero_masks(false);
    test_hooks::set_fixed_blinders(None);
    assert_ne!(base, base_b, "the two witnesses differ in the unmasked messages");
    // A = coordinates x samples; its rank and the relations y (y^T A = 0) among the revealed
    // values. A relation must be public: y^T b must not depend on the witness (else it would be
    // a leak not covered by the randomness).
    let a_t: Vec<Vec<EFI>> = cols.clone(); // samples x coordinates
    let null = nullspace(a_t, m);
    let rk = m - null.len();
    for y in &null {
        let va: EFI = y.iter().zip(&base).map(|(&a, &b)| a * b).sum();
        let vb: EFI = y.iter().zip(&base_b).map(|(&a, &b)| a * b).sum();
        assert_eq!(va, vb, "a linear relation among the revealed values depends on the witness");
    }
    eprintln!(
        "full-proof rank: {rk} of {m} affine masked coordinates; {} public linear relations, all witness-independent",
        null.len()
    );
    assert!(null.len() <= 8, "unexpectedly many relations");
}

/// Basis of `{x : a x = 0}` for an `r x n` matrix.
fn nullspace<EF: Field>(mut a: Vec<Vec<EF>>, n: usize) -> Vec<Vec<EF>> {
    let rows = a.len();
    let mut pivots = Vec::new();
    let mut r = 0;
    for c in 0..n {
        let Some(p) = (r..rows).find(|&i| a[i][c] != EF::ZERO) else { continue };
        a.swap(r, p);
        let inv = a[r][c].inverse();
        for j in c..n {
            a[r][j] *= inv;
        }
        for i in 0..rows {
            if i != r && a[i][c] != EF::ZERO {
                let f = a[i][c];
                for j in c..n {
                    let x = a[r][j];
                    a[i][j] -= f * x;
                }
            }
        }
        pivots.push(c);
        r += 1;
        if r == rows {
            break;
        }
    }
    let free: Vec<usize> = (0..n).filter(|c| !pivots.contains(c)).collect();
    free.iter()
        .map(|&f| {
            let mut x = vec![EF::ZERO; n];
            x[f] = EF::ONE;
            for (k, &pc) in pivots.iter().enumerate() {
                x[pc] = -a[k][f];
            }
            x
        })
        .collect()
}

const NPROBES: usize = 15;

fn low_byte(x: EFI) -> usize {
    let c: &[FI] = <EFI as BasedVectorSpace<FI>>::as_basis_coefficients_slice(&x);
    (c[0].as_canonical_u32() & 0xff) as usize
}

fn chi_uniform(h: &[u64]) -> f64 {
    let n: u64 = h.iter().sum();
    let e = n as f64 / h.len() as f64;
    h.iter().map(|&o| (o as f64 - e).powi(2) / e).sum()
}

fn chi_two_sample(a: &[u64], b: &[u64]) -> f64 {
    let (na, nb) = (a.iter().sum::<u64>() as f64, b.iter().sum::<u64>() as f64);
    a.iter()
        .zip(b)
        .filter(|(&x, &y)| x + y > 0)
        .map(|(&x, &y)| {
            let t = (x + y) as f64;
            let (ea, eb) = (t * na / (na + nb), t * nb / (na + nb));
            (x as f64 - ea).powi(2) / ea + (y as f64 - eb).powi(2) / eb
        })
        .sum()
}

/// Representative revealed coordinates: ZK-GKR (root claim, a middle round value, a leaf claim),
/// a per-AIR LogUp term, batch `s_0` coefficient and round value, stacked `s_0` coefficient and
/// round value, a (blinded) column opening and a stacking opening of a trace column.
fn probes(p: &Proof<SCI>) -> Vec<EFI> {
    let g = &p.zk.gkr_steps;
    let b = &p.batch_constraint_proof;
    let s = &p.stacking_proof;
    vec![
        g[0].claims[0],
        g[g.len() / 2].round_polys[0][1],
        g[g.len() - 1].claims[2],
        b.numerator_term_per_air[0],
        b.univariate_round_coeffs[2],
        b.sumcheck_round_polys[0][0],
        s.univariate_round_coeffs[1],
        s.sumcheck_round_polys[s.sumcheck_round_polys.len() - 1][1],
        b.column_openings[0][0][0],
        s.stacking_openings[0][0],
        // M4: WHIR probes
        p.whir_proof.whir_sumcheck_polys[0][0],
        p.whir_proof.final_poly[0],
        EFI::from(p.whir_proof.initial_round_opened_rows[0][0][0][0]),
        p.whir_proof.codeword_opened_values.first().map_or(EFI::ZERO, |r| r[0][0]),
        p.whir_proof.ood_values.first().copied().unwrap_or(EFI::ZERO),
    ]
}

/// Chi-square over 1280 fixed-coin proofs per witness (256 bins of the low byte of the first
/// base coordinate, 5 expected per bin, 255 dof; the 99.99% quantile is about 343): every probe is uniform for both
/// witnesses and the two witnesses are indistinguishable; with zero masks the same probes are
/// constant (detected).
#[test]
fn zk_full_proof_statistics_uniform_and_witness_independent() {
    const N: usize = 1280;
    const LIMIT: f64 = 360.0;
    let params = hvzk_params();
    let engine = PqRefEngine::<SCI>::new(params.clone());
    let fa = PermFixture::new(4, 23, false);
    let fb = PermFixture::new(4, 23, true);
    let (pk, _) = <PermFixture as TestFixture<SCI>>::keygen(&fa, &engine);
    // Masked runs in parallel (fresh OS-CSPRNG masks per proof); the zero-mask control runs on
    // this thread (the test hook is thread-local).
    let hist = |fx: &PermFixture, n: usize, parallel: bool| -> Vec<Vec<u64>> {
        use openvm_stark_backend::p3_maybe_rayon::prelude::*;
        let t0 = std::time::Instant::now();
        let samples: Vec<Vec<EFI>> = if parallel {
            (0..n).into_par_iter().map(|_| probes(&prove_fixed_coins(&params, fx, &pk))).collect()
        } else {
            (0..n).map(|_| probes(&prove_fixed_coins(&params, fx, &pk))).collect()
        };
        eprintln!("{n} fixed-coin proofs in {:.1} s", t0.elapsed().as_secs_f64());
        let mut h = vec![vec![0u64; 256]; NPROBES];
        for p in samples {
            for (k, v) in p.into_iter().enumerate() {
                h[k][low_byte(v)] += 1;
            }
        }
        h
    };
    let (ha, hb) = (hist(&fa, N, true), hist(&fb, N, true));
    for k in 0..NPROBES {
        let (ua, ub, ab) = (chi_uniform(&ha[k]), chi_uniform(&hb[k]), chi_two_sample(&ha[k], &hb[k]));
        eprintln!("probe {k}: uniform A {ua:.1}, uniform B {ub:.1}, A vs B {ab:.1}");
        assert!(ua < LIMIT && ub < LIMIT && ab < LIMIT, "probe {k}");
    }
    // Unmasked control: the same probes are a deterministic function of the witness.
    test_hooks::set_zero_masks(true);
    let (za, zb) = (hist(&fa, 32, false), hist(&fb, 32, false));
    test_hooks::set_zero_masks(false);
    let mut detected = 0;
    for k in 0..NPROBES {
        let c = chi_uniform(&za[k]);
        if c > 10.0 * LIMIT {
            detected += 1;
        }
        eprintln!("control probe {k}: uniform {c:.0}, A vs B {:.0}", chi_two_sample(&za[k], &zb[k]));
    }
    assert_eq!(detected, NPROBES, "unmasked control must be detected on every probe");
    // And the masked full-proof messages vary with the masks for one witness.
    let p1 = all_masked_coords(&prove_fixed_coins(&params, &fa, &pk));
    let p2 = all_masked_coords(&prove_fixed_coins(&params, &fa, &pk));
    assert!(p1.iter().zip(&p2).all(|(a, b)| a != b), "every masked coordinate is re-randomized");
}

// ---------------------------------------------------------------------------------------------
// 4. Section 6 zero-knowledge tests (docs/zk-engine-plan.md section 6), honest verifier
//    (fixed coins). Test 1 (simulator): by the rank / relation test above, every affine revealed
//    value is uniform on an affine subspace fixed by the statement, so the honest-verifier
//    simulator for those coordinates is "uniform subject to the public relations"; its output
//    distribution equals the real one for any witness, and the battery below compares real
//    proofs of different witnesses of one statement over all masked coordinates, including the
//    non-affine ones (ZK-GKR, blinded column openings) where no closed-form simulator is used.
// ---------------------------------------------------------------------------------------------

fn masked_samples(params: &SystemParams, fx: &PermFixture, pk: &MultiStarkProvingKey<SCI>, n: usize) -> Vec<Vec<EFI>> {
    use openvm_stark_backend::p3_maybe_rayon::prelude::*;
    (0..n).into_par_iter().map(|_| all_masked_coords(&prove_fixed_coins(params, fx, pk))).collect()
}

fn byte_hist(samples: &[Vec<EFI>], k: usize, f: impl Fn(&[EFI]) -> EFI) -> Vec<u64> {
    let mut h = vec![0u64; 256];
    for s in samples {
        h[low_byte(f(&s[..k + 1]))] += 1;
    }
    h
}

/// Section 6 tests 1-3: distinguisher battery over every masked coordinate of full proofs for
/// three witnesses of one statement (A; B = permuted rows; C = one witness bit flipped):
/// per-coordinate chi-square (uniformity and two-sample) on the low byte, per-bit frequency
/// z-scores (a linear distinguisher on the low bits), and 64 random pairwise sums; Bonferroni
/// over all statistics at 1e-6.
#[test]
fn zk_section6_distinguisher_battery() {
    const N: usize = 4096;
    let params = hvzk_params();
    let engine = PqRefEngine::<SCI>::new(params.clone());
    let fa = PermFixture::new(4, 31, false);
    let fb = PermFixture::new(4, 31, true);
    let mut fc = PermFixture::new(4, 31, false);
    fc.rows[0].1 ^= 1;
    let (pk, _) = <PermFixture as TestFixture<SCI>>::keygen(&fa, &engine);
    let (sa, sb, sc) = (
        masked_samples(&params, &fa, &pk, N),
        masked_samples(&params, &fb, &pk, N),
        masked_samples(&params, &fc, &pk, N),
    );
    let m = sa[0].len();
    // chi-square(255) at p = 1e-6 / (statistics) ~ 1e-10: about 255 + 6.4 sqrt(510) ~ 400 (WH).
    const CHI: f64 = 420.0;
    const Z: f64 = 6.7;
    let mut worst = (0.0f64, 0.0f64);
    for k in 0..m {
        let pick = |s: &[EFI]| s[k];
        let (ha, hb, hc) = (byte_hist(&sa, m - 1, pick), byte_hist(&sb, m - 1, pick), byte_hist(&sc, m - 1, pick));
        for (name, v) in [
            ("uniform A", chi_uniform(&ha)),
            ("A vs B", chi_two_sample(&ha, &hb)),
            ("A vs C", chi_two_sample(&ha, &hc)),
        ] {
            assert!(v < CHI, "coordinate {k}: {name} chi-square {v:.1}");
            worst.0 = worst.0.max(v);
        }
        for bit in 0..8 {
            let ones = |s: &[Vec<EFI>]| s.iter().filter(|x| (low_byte(x[k]) >> bit) & 1 == 1).count() as f64;
            let (pa, pc) = (ones(&sa) / N as f64, ones(&sc) / N as f64);
            let p = (pa + pc) / 2.0;
            let z = (pa - pc).abs() / (p * (1.0 - p) * 2.0 / N as f64).sqrt().max(1e-12);
            assert!(z < Z, "coordinate {k} bit {bit}: A vs C z = {z:.2}");
            worst.1 = worst.1.max(z);
        }
    }
    let mut x = 77u64;
    for _ in 0..64 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let (i, j) = ((x >> 33) as usize % m, (x >> 13) as usize % m);
        let sum = |s: &[EFI]| s[i] + s[j];
        let (ha, hb) = (byte_hist(&sa, m - 1, sum), byte_hist(&sb, m - 1, sum));
        let v = chi_two_sample(&ha, &hb);
        assert!(v < CHI, "pair ({i}, {j}): A vs B chi-square {v:.1}");
        worst.0 = worst.0.max(v);
    }
    eprintln!("section 6 battery: {m} masked coordinates x {N} proofs per witness; max chi-square {:.1}, max bit z {:.2}", worst.0, worst.1);
}

/// `compact-proof`: the length the proof would have in the plain encoding (every Merkle path in
/// full), from its compact encoded length.
#[cfg(feature = "compact-proof")]
fn plain_equivalent_len(proof: &Proof<SCI>, encoded: usize) -> usize {
    use openvm_stark_backend::{codec::EncodableConfig, compact_paths::encode_paths};
    let w = &proof.whir_proof;
    let mut len = encoded as isize;
    for paths in w.initial_round_merkle_proofs.iter().chain(&w.codeword_merkle_proofs) {
        if paths.is_empty() {
            continue;
        }
        let depth = paths[0].len();
        let mut compact = Vec::new();
        encode_paths::<SCI, _>(paths, depth, &mut compact).unwrap();
        let mut digest = Vec::new();
        <SCI as EncodableConfig>::encode_digest(&paths[0][0], &mut digest).unwrap();
        len += (paths.len() * depth * digest.len()) as isize - compact.len() as isize;
    }
    len as usize
}

/// Section 6 tests 4-6: no masked coordinate repeats across fresh proofs of one witness; every
/// proof has the same encoded length (fixed shape); a constant-seed RNG is detected.
#[test]
fn zk_section6_repeats_shape_and_rng() {
    use openvm_stark_backend::codec::Encode;
    const N: usize = 512;
    let params = hvzk_params();
    let engine = PqRefEngine::<SCI>::new(params.clone());
    let fa = PermFixture::new(4, 41, false);
    let (pk, vk) = <PermFixture as TestFixture<SCI>>::keygen(&fa, &engine);
    let repeats = |s: &[Vec<EFI>]| -> usize {
        (0..s[0].len())
            .map(|k| {
                let mut v: Vec<String> = s.iter().map(|x| format!("{:?}", x[k])).collect();
                v.sort();
                v.windows(2).filter(|w| w[0] == w[1]).count()
            })
            .sum()
    };
    let fresh = masked_samples(&params, &fa, &pk, N);
    assert_eq!(repeats(&fresh), 0, "a masked coordinate repeated across fresh proofs");
    // Test 6: a broken (constant-seed) RNG must be detected by test 4.
    test_hooks::set_mask_seed(Some(1));
    let broken: Vec<Vec<EFI>> = (0..8).map(|_| all_masked_coords(&prove_fixed_coins(&params, &fa, &pk))).collect();
    test_hooks::set_mask_seed(None);
    assert!(repeats(&broken) > 0, "constant-seed RNG not detected");
    // Test 5: fixed shape (real Fiat-Shamir proofs of three witnesses).
    let fb = PermFixture::new(4, 41, true);
    let mut fc = PermFixture::new(4, 41, false);
    fc.rows[0].1 ^= 1;
    let mut lens = Vec::new();
    for fx in [&fa, &fb, &fc] {
        for _ in 0..4 {
            let proof = <PermFixture as TestFixture<SCI>>::prove(fx, &engine, &pk);
            engine.verify(&vk, &proof).unwrap();
            let len = proof.encode_to_vec().unwrap().len();
            // With `compact-proof` the encoded length also depends on how the (public) query
            // positions share Merkle nodes; the proof's shape is what must be fixed, so compare
            // the plain-encoding length.
            #[cfg(feature = "compact-proof")]
            let len = plain_equivalent_len(&proof, len);
            lens.push(len);
        }
    }
    assert!(lens.windows(2).all(|w| w[0] == w[1]), "proof lengths differ: {lens:?}");
    eprintln!("section 6 tests 4-6: {N} proofs, no repeats; constant seed detected; length {} bytes for all witnesses", lens[0]);
}

//! Field-binding mutation tests for the payment-air verifier path (`engine.verify` of
//! openvm-stark-backend v2.1.0 with the default 100-bit app parameters, as `prove_and_verify`
//! uses it).
//!
//! One valid proof of the origin program (public chain id, public origin root, public count bits
//! for `index < count`, private record and siblings) is mutated field by field: every field of
//! `Proof` gets value mutations at sampled positions, every top-level vector is truncated and
//! extended, optional presence and the verifying-key pre-hash are altered. Each mutation must be
//! rejected with an error (a panic counts as a failure).
//!
//! `statement_must_be_checked_by_the_caller` shows that `verify` accepts
//! whichever public values the proof carries, so the application must compare them with the
//! statement it expects (as the zk-backend fork's `PqVerifier::verify_with_public_values` does).

use std::panic::{catch_unwind, AssertUnwindSafe};

use openvm_stark_backend::{
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    proof::{GkrLayerClaims, Proof, TraceVData},
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    StarkEngine,
};
use payment_air::{
    engine,
    program::{build, evaluate},
    programs::{membership, membership_witness, origin, origin_witness, ORIGIN_RECORD_BYTES},
    Engine, EF, F, SC,
};

const LOG_STACKED: usize = 20;
/// The origin program compares a 32-bit leaf index, so it needs the full depth.
const DEPTH: usize = 32;
const SAMPLES: usize = 4;

/// Numeric leaves of a proof part, addressable by index, each changeable to a different value.
trait Leaves {
    fn n(&self) -> usize;
    fn bump(&mut self, i: usize);
}
impl Leaves for F {
    fn n(&self) -> usize {
        1
    }
    fn bump(&mut self, _: usize) {
        *self += F::ONE;
    }
}
impl Leaves for EF {
    fn n(&self) -> usize {
        1
    }
    fn bump(&mut self, _: usize) {
        *self += EF::ONE;
    }
}
impl Leaves for usize {
    fn n(&self) -> usize {
        1
    }
    fn bump(&mut self, _: usize) {
        *self += 1;
    }
}
impl<T: Leaves, const N: usize> Leaves for [T; N] {
    fn n(&self) -> usize {
        self.iter().map(Leaves::n).sum()
    }
    fn bump(&mut self, mut i: usize) {
        for x in self.iter_mut() {
            if i < x.n() {
                return x.bump(i);
            }
            i -= x.n();
        }
        unreachable!()
    }
}
impl<T: Leaves> Leaves for Vec<T> {
    fn n(&self) -> usize {
        self.iter().map(Leaves::n).sum()
    }
    fn bump(&mut self, mut i: usize) {
        for x in self.iter_mut() {
            if i < x.n() {
                return x.bump(i);
            }
            i -= x.n();
        }
        unreachable!()
    }
}
impl<T: Leaves> Leaves for Option<T> {
    fn n(&self) -> usize {
        self.as_ref().map_or(0, Leaves::n)
    }
    fn bump(&mut self, i: usize) {
        self.as_mut().unwrap().bump(i)
    }
}
impl Leaves for TraceVData<SC> {
    fn n(&self) -> usize {
        1 + self.cached_commitments.n()
    }
    fn bump(&mut self, i: usize) {
        if i == 0 {
            self.log_height += 1
        } else {
            self.cached_commitments.bump(i - 1)
        }
    }
}
#[cfg(feature = "pqzk")]
impl Leaves for openvm_stark_backend::zk::gkr::ZkGkrStep<EF> {
    fn n(&self) -> usize {
        1 + self.round_polys.n() + self.claims.n() + 1
    }
    fn bump(&mut self, mut i: usize) {
        if i == 0 {
            return self.mask_sum += EF::ONE;
        }
        i -= 1;
        if i < self.round_polys.n() {
            return self.round_polys.bump(i);
        }
        i -= self.round_polys.n();
        if i < self.claims.n() {
            return self.claims.bump(i);
        }
        self.mask_eval += EF::ONE
    }
}
impl Leaves for GkrLayerClaims<SC> {
    fn n(&self) -> usize {
        4
    }
    fn bump(&mut self, i: usize) {
        *[&mut self.p_xi_0, &mut self.p_xi_1, &mut self.q_xi_0, &mut self.q_xi_1][i] += EF::ONE;
    }
}

type Part = (&'static str, fn(&mut Proof<SC>) -> &mut dyn Leaves);

/// Every field of `Proof` (upstream v2.1.0 has no hiding-merkle salts). Under the fork's `zk`
/// (pqzk) the plain GKR layer claims and sumcheck polynomials are empty (`q0_claim = 0`, still
/// mutated) and the ZK section (`proof.zk`) carries the masked GKR steps and mask sums.
fn parts() -> Vec<Part> {
    let mut v: Vec<Part> = vec![
        ("common_main_commit", |p| &mut p.common_main_commit),
        ("trace_vdata", |p| &mut p.trace_vdata),
        ("public_values", |p| &mut p.public_values),
        ("gkr.logup_pow_witness", |p| &mut p.gkr_proof.logup_pow_witness),
        ("gkr.q0_claim", |p| &mut p.gkr_proof.q0_claim),
        ("gkr.claims_per_layer", |p| &mut p.gkr_proof.claims_per_layer),
        ("gkr.sumcheck_polys", |p| &mut p.gkr_proof.sumcheck_polys),
        ("bc.numerator_term_per_air", |p| &mut p.batch_constraint_proof.numerator_term_per_air),
        ("bc.denominator_term_per_air", |p| &mut p.batch_constraint_proof.denominator_term_per_air),
        ("bc.univariate_round_coeffs", |p| &mut p.batch_constraint_proof.univariate_round_coeffs),
        ("bc.sumcheck_round_polys", |p| &mut p.batch_constraint_proof.sumcheck_round_polys),
        ("bc.column_openings", |p| &mut p.batch_constraint_proof.column_openings),
        ("stack.univariate_round_coeffs", |p| &mut p.stacking_proof.univariate_round_coeffs),
        ("stack.sumcheck_round_polys", |p| &mut p.stacking_proof.sumcheck_round_polys),
        ("stack.stacking_openings", |p| &mut p.stacking_proof.stacking_openings),
        ("whir.mu_pow_witness", |p| &mut p.whir_proof.mu_pow_witness),
        ("whir.whir_sumcheck_polys", |p| &mut p.whir_proof.whir_sumcheck_polys),
        ("whir.codeword_commits", |p| &mut p.whir_proof.codeword_commits),
        ("whir.ood_values", |p| &mut p.whir_proof.ood_values),
        ("whir.folding_pow_witnesses", |p| &mut p.whir_proof.folding_pow_witnesses),
        ("whir.query_phase_pow_witnesses", |p| &mut p.whir_proof.query_phase_pow_witnesses),
        ("whir.initial_round_opened_rows", |p| &mut p.whir_proof.initial_round_opened_rows),
        ("whir.initial_round_merkle_proofs", |p| &mut p.whir_proof.initial_round_merkle_proofs),
        ("whir.codeword_opened_values", |p| &mut p.whir_proof.codeword_opened_values),
        ("whir.codeword_merkle_proofs", |p| &mut p.whir_proof.codeword_merkle_proofs),
        ("whir.final_poly", |p| &mut p.whir_proof.final_poly),
    ];
    #[cfg(feature = "pqzk")]
    {
        v.retain(|(n, _)| *n != "gkr.claims_per_layer" && *n != "gkr.sumcheck_polys");
        v.push(("zk.gkr_steps", |p| &mut p.zk.gkr_steps));
        v.push(("zk.batch_mask_sum", |p| &mut p.zk.batch_mask_sum));
        v.push(("zk.batch_mask_eval", |p| &mut p.zk.batch_mask_eval));
        v.push(("zk.stack_mask_sum", |p| &mut p.zk.stack_mask_sum));
    }
    v
}

/// Truncate / extend every top-level vector of the proof (true = applied).
fn shape_mutations() -> Vec<(&'static str, fn(&mut Proof<SC>, bool) -> bool)> {
    macro_rules! shape {
        ($name:literal, $($f:ident).+) => {
            ($name, |p: &mut Proof<SC>, extend: bool| {
                let v = &mut p.$($f).+;
                if extend {
                    match v.last().cloned() {
                        Some(x) => v.push(x),
                        None => return false,
                    }
                } else if v.pop().is_none() {
                    return false;
                }
                true
            })
        };
    }
    #[allow(unused_mut)]
    let mut v: Vec<(&'static str, fn(&mut Proof<SC>, bool) -> bool)> = vec![
        shape!("trace_vdata", trace_vdata),
        shape!("public_values", public_values),
        shape!("gkr.claims_per_layer", gkr_proof.claims_per_layer),
        shape!("gkr.sumcheck_polys", gkr_proof.sumcheck_polys),
        shape!("bc.numerator_term_per_air", batch_constraint_proof.numerator_term_per_air),
        shape!("bc.denominator_term_per_air", batch_constraint_proof.denominator_term_per_air),
        shape!("bc.univariate_round_coeffs", batch_constraint_proof.univariate_round_coeffs),
        shape!("bc.sumcheck_round_polys", batch_constraint_proof.sumcheck_round_polys),
        shape!("bc.column_openings", batch_constraint_proof.column_openings),
        shape!("stack.univariate_round_coeffs", stacking_proof.univariate_round_coeffs),
        shape!("stack.sumcheck_round_polys", stacking_proof.sumcheck_round_polys),
        shape!("stack.stacking_openings", stacking_proof.stacking_openings),
        shape!("whir.whir_sumcheck_polys", whir_proof.whir_sumcheck_polys),
        shape!("whir.codeword_commits", whir_proof.codeword_commits),
        shape!("whir.ood_values", whir_proof.ood_values),
        shape!("whir.folding_pow_witnesses", whir_proof.folding_pow_witnesses),
        shape!("whir.query_phase_pow_witnesses", whir_proof.query_phase_pow_witnesses),
        shape!("whir.initial_round_opened_rows", whir_proof.initial_round_opened_rows),
        shape!("whir.initial_round_merkle_proofs", whir_proof.initial_round_merkle_proofs),
        shape!("whir.codeword_opened_values", whir_proof.codeword_opened_values),
        shape!("whir.codeword_merkle_proofs", whir_proof.codeword_merkle_proofs),
        shape!("whir.final_poly", whir_proof.final_poly),
    ];
    #[cfg(feature = "pqzk")]
    {
        v.retain(|(n, _)| *n != "gkr.claims_per_layer" && *n != "gkr.sumcheck_polys");
        v.push(shape!("zk.gkr_steps", zk.gkr_steps));
    }
    v
}

struct Fixture {
    eng: Engine,
    vk: MultiStarkVerifyingKey<SC>,
    proof: Proof<SC>,
}

/// Origin program at small depth with consistent private data; index 1 < count 3.
fn origin_fixture(seed: u8) -> Fixture {
    let (p, ids) = origin(DEPTH);
    let chain = [seed; 32];
    let record: Vec<u8> = (0..ORIGIN_RECORD_BYTES).map(|i| (i as u8) ^ seed).collect();
    let siblings: Vec<[u8; 64]> = (0..DEPTH).map(|l| [l as u8 + seed; 64]).collect();
    // First pass computes the root, second pass uses it as the public anchor.
    let w = origin_witness(&ids, chain, &record, 1, 3, &siblings, [0; 64]);
    let root: [u8; 64] = evaluate(&p, &w).vals[ids.root as usize][..64].try_into().unwrap();
    let w = origin_witness(&ids, chain, &record, 1, 3, &siblings, root);
    let built = build(&p, &evaluate(&p, &w));
    let eng = engine(LOG_STACKED);
    let (pk, vk) = payment_air::keygen(&eng, &built.airs);
    let d_pk = eng.device().transport_pk_to_device(&pk);
    let ctx = ProvingContext::new(
        built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect(),
    );
    let proof = eng.prove(&d_pk, ctx).expect("honest proof");
    eng.verify(&vk, &proof).expect("honest proof verifies");
    Fixture { eng, vk, proof }
}

/// Some(true) accepted, Some(false) rejected with an error, None verifier panic.
fn verdict(f: &Fixture, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> Option<bool> {
    catch_unwind(AssertUnwindSafe(|| f.eng.verify(vk, proof).is_ok())).ok()
}

#[test]
fn every_proof_field_is_bound() {
    let f = origin_fixture(7);
    let mut accepted = vec![];
    let mut panicked = vec![];
    let mut tried = 0;
    for (name, get) in parts() {
        let n = get(&mut f.proof.clone()).n();
        assert!(n > 0 || name == "trace_vdata", "{name}: empty in the fixture, extend coverage");
        let picks: Vec<usize> = if n <= SAMPLES {
            (0..n).collect()
        } else {
            (0..SAMPLES).map(|i| i * (n - 1) / (SAMPLES - 1)).collect()
        };
        for i in picks {
            let mut p = f.proof.clone();
            get(&mut p).bump(i);
            tried += 1;
            match verdict(&f, &f.vk, &p) {
                Some(true) => accepted.push((name, i)),
                Some(false) => {}
                None => panicked.push((name, "value", i)),
            }
        }
    }
    for (name, apply) in shape_mutations() {
        for extend in [false, true] {
            let mut p = f.proof.clone();
            if !apply(&mut p, extend) {
                continue;
            }
            tried += 1;
            match verdict(&f, &f.vk, &p) {
                Some(true) => accepted.push((name, extend as usize)),
                Some(false) => {}
                None => panicked.push((name, if extend { "extend" } else { "truncate" }, 0)),
            }
        }
    }
    eprintln!("{tried} mutations, {} accepted, {} panics", accepted.len(), panicked.len());
    assert!(accepted.is_empty(), "UNBOUND proof fields (accepted after mutation): {accepted:?}");
    assert!(panicked.is_empty(), "verifier panicked on: {panicked:?}");
}

#[test]
fn statement_and_key_mutations_rejected() {
    let f = origin_fixture(9);
    let reject = |what: &str, vk: &MultiStarkVerifyingKey<SC>, p: &Proof<SC>| {
        assert_eq!(verdict(&f, vk, p), Some(false), "{what}");
    };
    // Each public byte (chain id, origin root, count bits) changed alone.
    for (air, pvs) in f.proof.public_values.iter().enumerate() {
        for i in 0..pvs.len() {
            let mut p = f.proof.clone();
            p.public_values[air][i] += F::ONE;
            reject(&format!("public value air {air} #{i}"), &f.vk, &p);
        }
    }
    // Verifying-key pre-hash (first absorb of the transcript).
    let mut vk = f.vk.clone();
    vk.pre_hash[0] += F::ONE;
    reject("vk pre_hash", &vk, &f.proof);
    // Dropping any present trace.
    for air in 0..f.proof.trace_vdata.len() {
        let mut p = f.proof.clone();
        p.trace_vdata[air] = None;
        p.public_values[air].clear();
        reject(&format!("drop trace {air}"), &f.vk, &p);
    }
    // A proof for one program is not a proof for another program (different vk).
    let (p2, ids2) = membership(2);
    let w = membership_witness(&ids2, [1; 32], [0; 64], 0, &[[0; 64]; 2], [0; 64]);
    let built = build(&p2, &evaluate(&p2, &w));
    let (_, other_vk) = payment_air::keygen(&f.eng, &built.airs);
    reject("other program vk", &other_vk, &f.proof);
}

/// By design of the low-level API, `verify` checks the proof against the public
/// values it carries. Two honest proofs for different statements both verify under the same key;
/// only an explicit comparison with the expected statement tells them apart.
#[test]
fn statement_must_be_checked_by_the_caller() {
    let a = origin_fixture(3);
    let b = origin_fixture(4);
    assert_eq!(a.vk.pre_hash, b.vk.pre_hash, "same program, same key");
    assert_ne!(a.proof.public_values, b.proof.public_values);
    // Both verify under the common key: the verifier alone does not know which statement the
    // caller meant.
    assert!(a.eng.verify(&a.vk, &b.proof).is_ok());
    // The binding the application must add: exact public values, in key order.
    let expected_a = a.proof.public_values.clone();
    let statement_ok = |p: &Proof<SC>| p.public_values == expected_a;
    assert!(statement_ok(&a.proof));
    assert!(!statement_ok(&b.proof));
}

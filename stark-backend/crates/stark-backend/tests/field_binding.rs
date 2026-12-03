//! z0 fork, security audit (docs/security-audit.md in the z0 project, recommendation R1):
//! verifier field-binding mutation tests.
//!
//! The dusk-plonk and jf-plonk bugs were prover-supplied values that the verifier used but never
//! checked or absorbed. This file takes one valid proof per configuration, walks its serde
//! representation, and changes one numeric leaf at a time (every field of `Proof`, sampled per
//! field path). It also truncates and extends every vector, toggles optional-trace presence,
//! swaps public values between AIRs and alters the verifying-key pre-hash. Every mutation must be
//! rejected, either at decoding or by `verify`. Verifier panics are counted as failures (a
//! malformed proof must be refused with an error, not crash a node).
//!
//! The one documented exception (upstream behaviour, default build only): a proof-of-work witness
//! whose configured grinding is 0 bits is never observed by `check_witness`
//! (transcript/traits.rs), so changing it leaves the proof valid. With `pq128` the fork requires
//! the canonical zero witness at 0 bits (audit finding ZK-1, fixed);
//! `pq_preset_*_zero_grinding_witnesses_are_bound` pin that.
//! Under the upstream toy test parameters a changed PoW witness can also be accepted by chance
//! (see `assert_all_bound`); the 100-bit run tolerates nothing.
//!
//! Under feature `zk` (M3.4-M3.6) the same sweep covers the ZK section (`/zk/...`: ZK-GKR steps,
//! batch mask sum and evaluation, stacked masking sum), the emptied plain GKR fields, and (inside
//! the common-main commitment and its openings) the mask table, `R` columns and reserved cells.
//!
//! Run: `cargo test --release -p openvm-stark-backend --test field_binding`
//! ZK:  `cargo test --release -p openvm-stark-backend --features zk --test field_binding`
//! PQ:  `cargo test --release -p openvm-stark-backend --features pq128,openvm-stark-sdk/pq128 \
//!       --test field_binding`

use std::{
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
};

use openvm_stark_backend::{
    keygen::types::MultiStarkVerifyingKey,
    proof::Proof,
    test_utils::{default_test_params_small, FibFixture, MixtureFixture, TestFixture},
    StarkEngine, StarkProtocolConfig, SystemParams,
};
use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

/// Leaves sampled per field path (first, last and evenly spaced in between).
const SAMPLES_PER_PATH: usize = 12;

#[derive(Debug, Default)]
struct Sweep {
    /// field path -> number of mutations tried
    tried: BTreeMap<String, usize>,
    /// (field path, concrete JSON pointer, kind) that verified after mutation
    accepted: Vec<(String, String, &'static str)>,
    /// (field path, concrete JSON pointer, kind) that made the verifier panic
    panicked: Vec<(String, String, &'static str)>,
}

fn group_of(pointer: &str) -> String {
    pointer
        .split('/')
        .map(|seg| {
            if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                "*"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn collect(value: &Value, pointer: String, leaves: &mut Vec<String>, arrays: &mut Vec<String>) {
    match value {
        Value::Number(_) => leaves.push(pointer),
        Value::Array(items) => {
            arrays.push(pointer.clone());
            for (i, item) in items.iter().enumerate() {
                collect(item, format!("{pointer}/{i}"), leaves, arrays);
            }
        }
        Value::Object(map) => {
            for (k, item) in map {
                collect(item, format!("{pointer}/{k}"), leaves, arrays);
            }
        }
        _ => {}
    }
}

fn sample_by_group(pointers: Vec<String>) -> BTreeMap<String, Vec<String>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in pointers {
        groups.entry(group_of(&p)).or_default().push(p);
    }
    for list in groups.values_mut() {
        let n = list.len();
        if n > SAMPLES_PER_PATH {
            let picked: Vec<String> = (0..SAMPLES_PER_PATH)
                .map(|i| list[i * (n - 1) / (SAMPLES_PER_PATH - 1)].clone())
                .collect();
            *list = picked;
        }
    }
    groups
}

/// Changes a JSON number to a different value that stays in range for every field and digest
/// encoding used here (Monty-form `u32` below the modulus, `u64` SHA3 words, `usize`).
fn bump(n: &serde_json::Number) -> Value {
    let v = n.as_u64().expect("proof leaves are unsigned");
    Value::from(if v == 0 { 1 } else { v - 1 })
}

/// Changes the first numeric leaf of any serializable value (used for digests).
fn mutate_first_leaf<T: Serialize + DeserializeOwned>(t: &T) -> T {
    let mut v = serde_json::to_value(t).unwrap();
    let (mut leaves, mut arrays) = (vec![], vec![]);
    collect(&v, String::new(), &mut leaves, &mut arrays);
    let slot = v.pointer_mut(&leaves[0]).unwrap();
    *slot = bump(slot.as_number().unwrap());
    serde_json::from_value(v).unwrap()
}

/// Outcome of one mutated proof: `Some(true)` accepted, `Some(false)` rejected, `None` panic.
fn verdict<E: StarkEngine>(
    engine: &E,
    vk: &MultiStarkVerifyingKey<E::SC>,
    mutated: Value,
) -> Option<bool> {
    let Ok(proof) = serde_json::from_value::<Proof<E::SC>>(mutated) else {
        return Some(false); // refused at decoding
    };
    catch_unwind(AssertUnwindSafe(|| engine.verify(vk, &proof).is_ok())).ok()
}

/// Whether a mutation at `group` may legitimately be accepted: only a PoW witness whose
/// configured grinding is zero (never observed, see module docs).
fn zero_grinding_witness(params: &SystemParams, group: &str) -> bool {
    // With `pq128` the fork requires the canonical (zero) witness at 0 bits (ZK-1 fixed), so no
    // PoW witness may be changed.
    if cfg!(feature = "pq128") {
        return false;
    }
    match group {
        "/gkr_proof/logup_pow_witness" => params.logup.pow_bits == 0,
        "/whir_proof/mu_pow_witness" => params.whir.mu_pow_bits == 0,
        "/whir_proof/folding_pow_witnesses/*" => params.whir.folding_pow_bits == 0,
        "/whir_proof/query_phase_pow_witnesses/*" => params.whir.query_phase_pow_bits == 0,
        _ => false,
    }
}

fn sweep<E: StarkEngine>(
    engine: &E,
    vk: &MultiStarkVerifyingKey<E::SC>,
    proof: &Proof<E::SC>,
) -> Sweep {
    engine.verify(vk, proof).expect("honest proof verifies");
    let base = serde_json::to_value(proof).unwrap();
    let (mut leaves, mut arrays) = (vec![], vec![]);
    collect(&base, String::new(), &mut leaves, &mut arrays);
    let mut out = Sweep::default();
    let record = |out: &mut Sweep, group: &str, ptr: &str, kind, v: Option<bool>| {
        *out.tried.entry(group.to_string()).or_default() += 1;
        match v {
            Some(true) => out.accepted.push((group.to_string(), ptr.to_string(), kind)),
            Some(false) => {}
            None => out.panicked.push((group.to_string(), ptr.to_string(), kind)),
        }
    };

    // 1. Value mutations: every numeric field of the proof.
    for (group, ptrs) in sample_by_group(leaves) {
        for ptr in ptrs {
            let mut m = base.clone();
            let slot = m.pointer_mut(&ptr).unwrap();
            *slot = bump(slot.as_number().unwrap());
            record(&mut out, &group, &ptr, "value", verdict(engine, vk, m));
        }
    }
    // 2. Shape mutations: drop the last element / duplicate it, for every vector.
    for (group, ptrs) in sample_by_group(arrays) {
        for ptr in ptrs {
            let arr = base.pointer(&ptr).unwrap().as_array().unwrap();
            if let Some(last) = arr.last().cloned() {
                let mut m = base.clone();
                m.pointer_mut(&ptr).unwrap().as_array_mut().unwrap().pop();
                record(&mut out, &group, &ptr, "truncate", verdict(engine, vk, m));
                let mut m = base.clone();
                m.pointer_mut(&ptr).unwrap().as_array_mut().unwrap().push(last);
                record(&mut out, &group, &ptr, "extend", verdict(engine, vk, m));
            } else {
                // Empty vector: inserting anything must be refused. Use a scalar 0; decoding into
                // a nested type fails, which is a rejection too.
                let mut m = base.clone();
                m.pointer_mut(&ptr).unwrap().as_array_mut().unwrap().push(Value::from(0u64));
                record(&mut out, &group, &ptr, "extend", verdict(engine, vk, m));
            }
        }
    }
    out
}

/// Statement-level mutations that are not single leaves: optional-trace presence, public values
/// moved between AIRs, and the verifying-key pre-hash the transcript starts from.
fn statement_mutations<E: StarkEngine>(
    engine: &E,
    vk: &MultiStarkVerifyingKey<E::SC>,
    proof: &Proof<E::SC>,
) {
    let reject = |what: &str, p: &Proof<E::SC>, k: &MultiStarkVerifyingKey<E::SC>| {
        let ok = catch_unwind(AssertUnwindSafe(|| engine.verify(k, p).is_ok()));
        assert_eq!(ok.ok(), Some(false), "{what}: must be rejected without panic");
    };
    // vk pre-hash (vk identity, absorbed first)
    let mut k = vk.clone();
    k.pre_hash = mutate_first_leaf(&k.pre_hash);
    reject("vk pre_hash", proof, &k);

    // Presence toggles.
    for air in 0..proof.trace_vdata.len() {
        let mut p = proof.clone();
        if p.trace_vdata[air].is_some() {
            p.trace_vdata[air] = None;
            p.public_values[air].clear();
            reject(&format!("drop trace {air}"), &p, vk);
        } else if let Some(donor) = proof.trace_vdata.iter().flatten().next() {
            p.trace_vdata[air] = Some(donor.clone());
            p.public_values[air] = vec![<<E::SC as StarkProtocolConfig>::F as PrimeCharacteristicRing>::ZERO; vk.inner.per_air[air].params.num_public_values];
            reject(&format!("add trace {air}"), &p, vk);
        }
    }
    // Public values exchanged between two AIRs that both have some.
    let with_pvs: Vec<usize> = (0..proof.public_values.len())
        .filter(|&i| !proof.public_values[i].is_empty())
        .collect();
    for w in with_pvs.windows(2) {
        if proof.public_values[w[0]] != proof.public_values[w[1]]
            && proof.public_values[w[0]].len() == proof.public_values[w[1]].len()
        {
            let mut p = proof.clone();
            p.public_values.swap(w[0], w[1]);
            reject("swap public values", &p, vk);
        }
    }
}

fn is_pow_witness(group: &str) -> bool {
    matches!(
        group,
        "/gkr_proof/logup_pow_witness"
            | "/whir_proof/mu_pow_witness"
            | "/whir_proof/folding_pow_witnesses/*"
            | "/whir_proof/query_phase_pow_witnesses/*"
    )
}

/// `toy`: the upstream small test parameters (about 5 bits of WHIR security, 1-3 grinding bits).
/// There a changed PoW witness passes its check with probability 2^-bits and re-randomizes every
/// later challenge, and the honest responses then pass the toy-soundness checks often enough to
/// be seen. That is the parameters' soundness error, not a binding gap, so toy runs tolerate PoW
/// witness acceptances; the 100-bit and PQ-preset runs tolerate only zero-grinding witnesses.
fn assert_all_bound(label: &str, params: &SystemParams, toy: bool, s: &Sweep) {
    let unexpected: Vec<_> = s
        .accepted
        .iter()
        .filter(|(g, _, kind)| {
            !(*kind == "value" && (zero_grinding_witness(params, g) || (toy && is_pow_witness(g))))
        })
        .collect();
    eprintln!(
        "[{label}] {} field paths, {} mutations, {} accepted ({} allowed PoW witness), {} panics",
        s.tried.len(),
        s.tried.values().sum::<usize>(),
        s.accepted.len(),
        s.accepted.len() - unexpected.len(),
        s.panicked.len()
    );
    assert!(s.panicked.is_empty(), "[{label}] verifier panicked on: {:#?}", s.panicked);
    assert!(unexpected.is_empty(), "[{label}] UNBOUND proof fields: {unexpected:#?}");
    // Coverage: every top-level proof part must have been mutated.
    for part in [
        "/common_main_commit",
        "/trace_vdata",
        "/public_values",
        "/gkr_proof/logup_pow_witness",
        "/gkr_proof/q0_claim",
        "/gkr_proof/claims_per_layer",
        "/gkr_proof/sumcheck_polys",
        "/batch_constraint_proof/numerator_term_per_air",
        "/batch_constraint_proof/denominator_term_per_air",
        "/batch_constraint_proof/univariate_round_coeffs",
        "/batch_constraint_proof/sumcheck_round_polys",
        "/batch_constraint_proof/column_openings",
        "/stacking_proof/univariate_round_coeffs",
        "/stacking_proof/sumcheck_round_polys",
        "/stacking_proof/stacking_openings",
        "/whir_proof/mu_pow_witness",
        "/whir_proof/whir_sumcheck_polys",
        "/whir_proof/codeword_commits",
        "/whir_proof/ood_values",
        "/whir_proof/folding_pow_witnesses",
        "/whir_proof/query_phase_pow_witnesses",
        "/whir_proof/initial_round_opened_rows",
        "/whir_proof/initial_round_merkle_proofs",
        "/whir_proof/codeword_opened_values",
        "/whir_proof/codeword_merkle_proofs",
        "/whir_proof/final_poly",
    ] {
        assert!(
            s.tried.keys().any(|g| g.starts_with(part)),
            "[{label}] no mutation reached {part}"
        );
    }
    #[cfg(feature = "zk")]
    for part in [
        "/zk/gkr_steps",
        "/zk/gkr_steps/*/mask_sum",
        "/zk/gkr_steps/*/round_polys",
        "/zk/gkr_steps/*/claims",
        "/zk/gkr_steps/*/mask_eval",
        "/zk/batch_mask_sum",
        "/zk/batch_mask_eval",
        "/zk/stack_mask_sum",
    ] {
        // Proofs without interactions have no ZK-GKR steps (the empty list is still mutated).
        if part.starts_with("/zk/gkr_steps/") && !label.ends_with("/mixture") {
            continue;
        }
        assert!(
            s.tried.keys().any(|g| g.starts_with(part)),
            "[{label}] no mutation reached {part}"
        );
    }
}

/// Returns the accepted groups of the optional-AIR sweep (for the zero-grinding assertions).
fn run_suite<E: StarkEngine>(label: &str, params: SystemParams, toy: bool) -> Vec<String> {
    let engine = E::new(params.clone());
    // Mixture: interactions (GKR non-empty), preprocessed, cached mains, public values.
    let fx = MixtureFixture::standard(5, engine.config().clone());
    let (vk, proof) = fx.keygen_and_prove(&engine);
    let s = sweep(&engine, &vk, &proof);
    assert_all_bound(&format!("{label}/mixture"), &params, toy, &s);
    statement_mutations(&engine, &vk, &proof);

    // Optional AIRs, one absent: presence bits and absent-slot public values.
    let fx = FibFixture::new_with_num_airs(0, 1, 16, 3).with_empty_air_indices(vec![1]);
    let (vk, proof) = fx.keygen_and_prove(&engine);
    let s = sweep(&engine, &vk, &proof);
    assert_all_bound(&format!("{label}/optional"), &params, toy, &s);
    statement_mutations(&engine, &vk, &proof);
    s.accepted.into_iter().map(|(g, _, _)| g).collect()
}

#[test]
fn default_config_toy_params_every_proof_field_is_bound() {
    use openvm_stark_sdk::config::baby_bear_poseidon2::{BabyBearPoseidon2RefEngine, DuplexSponge};
    run_suite::<BabyBearPoseidon2RefEngine<DuplexSponge>>(
        "bb-poseidon2-toy",
        default_test_params_small(),
        true,
    );
}

/// Upstream default 100-bit app parameters (grinding on): no mutation may be accepted.
#[test]
fn default_config_100_bit_params_every_proof_field_is_bound() {
    use openvm_stark_sdk::config::{
        app_params_with_100_bits_security,
        baby_bear_poseidon2::{BabyBearPoseidon2RefEngine, DuplexSponge},
    };
    let accepted = run_suite::<BabyBearPoseidon2RefEngine<DuplexSponge>>(
        "bb-poseidon2-100bit",
        app_params_with_100_bits_security(12),
        false,
    );
    assert!(accepted.is_empty());
}

#[cfg(feature = "pq128")]
mod pq {
    use openvm_stark_sdk::config::pq::{
        pq_app_params, Pq128InnerConfig, Pq128RootConfig, PqRefEngine,
    };

    use super::*;

    #[test]
    fn pq128_inner_toy_params_every_proof_field_is_bound() {
        run_suite::<PqRefEngine<Pq128InnerConfig>>("pq128-inner-toy", default_test_params_small(), true);
    }

    #[test]
    fn pq128_root_toy_params_every_proof_field_is_bound() {
        run_suite::<PqRefEngine<Pq128RootConfig>>("pq128-root-toy", default_test_params_small(), true);
    }

    /// Production PQ app preset (0-bit grinding everywhere). Audit finding ZK-1 is fixed under
    /// `pq128`: a changed PoW witness is refused even with 0 bits of grinding, so every field,
    /// including the four PoW witness fields, is bound.
    fn pq_preset<SC: openvm_stark_sdk::config::pq::PqConfig>(label: &str) {
        let params = pq_app_params(12).unwrap();
        let accepted = run_suite::<PqRefEngine<SC>>(label, params, false);
        for g in [
            "/whir_proof/mu_pow_witness",
            "/whir_proof/folding_pow_witnesses/*",
            "/whir_proof/query_phase_pow_witnesses/*",
            "/gkr_proof/logup_pow_witness",
        ] {
            assert!(!accepted.iter().any(|a| a == g), "{label}: {g} must be bound (ZK-1)");
        }
    }

    #[test]
    fn pq_preset_inner_zero_grinding_witnesses_are_bound() {
        pq_preset::<Pq128InnerConfig>("pq-app-preset-inner");
    }

    #[test]
    fn pq_preset_root_zero_grinding_witnesses_are_bound() {
        pq_preset::<Pq128RootConfig>("pq-app-preset-root");
    }
}

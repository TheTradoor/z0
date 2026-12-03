//! z0 fork, M5 (plan 13.14): root profiles selected by parameter set. The mainnet-eligible root
//! (unique decoding, SHA3-512) and the EXPERIMENTAL `pq-johnson-m2-d52` root (Johnson regime at
//! m = 2, 52-byte SHAKE256 digests), at rate 1/8 and 1/64.
//!   cargo test --release -p openvm-stark-sdk --features pq128 --test pq_experimental -- --nocapture
//! Toy root-shaped measurement (stacked height 2^20):
//!   ... -- --ignored --nocapture root_profiles_measure
#![cfg(feature = "pq128")]

use std::time::Instant;

use openvm_stark_backend::{
    codec::{Decode, Encode},
    proof::Proof,
    soundness::pq::{PqTarget, PqWorkload},
    test_utils::{FibFixture, TestFixture},
    StarkEngine, SystemParams, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{
    estimate, pq_root_params, pq_root_params_johnson_m2_d52, pq_root_params_with_blowup, PqConfig,
    PqParamSet, PqRefEngine, PqVerifier, PqVerifyError, Pq128RootConfig, Pq128RootD52Config,
    PQ_JOHNSON_M2_D52,
};

fn queries(p: &SystemParams) -> Vec<usize> {
    p.whir.rounds.iter().map(|r| r.num_queries).collect()
}

fn set<SC: PqConfig>(params: SystemParams) -> PqParamSet {
    PqParamSet { config_id: SC::CONFIG_ID.to_string(), target: PqTarget::QROM_128, params }
}

#[test]
fn root_profiles_estimator_and_selection() {
    for log_blowup in [3usize, 6] {
        let unique = pq_root_params_with_blowup(log_blowup).expect("unique root preset");
        let exp = pq_root_params_johnson_m2_d52(log_blowup).expect("experimental root preset");
        assert_eq!(unique.whir.proximity, WhirProximityStrategy::UniqueDecoding);
        assert_eq!(exp.whir.proximity, WhirProximityStrategy::ListDecoding { m: 2 });
        let eu = estimate::<Pq128RootConfig>(&unique, PqWorkload::recursion_family(&unique), PqTarget::QROM_128);
        let ee = estimate::<Pq128RootD52Config>(&exp, PqWorkload::recursion_family(&exp), PqTarget::QROM_128);
        assert!(eu.meets_target() && ee.meets_target());
        eprintln!(
            "rate 1/{}: unique/sha3-512 queries {:?} (sum {}), RBR {:.1}, security {:.1} | {PQ_JOHNSON_M2_D52} queries {:?} (sum {}), RBR {:.1}, security {:.1}",
            1 << log_blowup,
            queries(&unique),
            queries(&unique).iter().sum::<usize>(),
            eu.rbr_bits,
            eu.security_bits,
            queries(&exp),
            queries(&exp).iter().sum::<usize>(),
            ee.rbr_bits,
            ee.security_bits,
        );
        eprintln!("  experimental estimate:\n{ee}");
        assert!(queries(&exp).iter().sum::<usize>() < queries(&unique).iter().sum::<usize>());

        // The regime and the digest length are part of the pinned set, so of params_id.
        let su = set::<Pq128RootConfig>(unique.clone());
        let se = set::<Pq128RootD52Config>(exp.clone());
        assert!(!su.is_experimental());
        assert!(se.is_experimental());
        assert_ne!(su.params_id(), se.params_id());
        // Unique decoding with the 52-byte config is still experimental (P-2), and Johnson with
        // SHA3-512 too (P-1).
        assert!(set::<Pq128RootD52Config>(unique.clone()).is_experimental());
        assert!(set::<Pq128RootConfig>(exp.clone()).is_experimental());
    }
    assert!(!set::<Pq128RootConfig>(pq_root_params().unwrap()).is_experimental());
}

#[test]
fn experimental_profile_proves_and_is_refused_by_mainnet_verifier() {
    let params = pq_root_params_johnson_m2_d52(3).unwrap();
    let engine = PqRefEngine::<Pq128RootD52Config>::new(params.clone());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("experimental proof verifies");
    let bytes = proof.encode_to_vec().unwrap();
    let back = Proof::<Pq128RootD52Config>::decode_from_bytes(&bytes).unwrap();
    assert_eq!(back, proof);

    let pinned = set::<Pq128RootD52Config>(params);
    assert!(matches!(
        PqVerifier::<Pq128RootD52Config>::new(pinned.clone(), vk.clone()),
        Err(PqVerifyError::ExperimentalParams { .. })
    ));
    let verifier = PqVerifier::<Pq128RootD52Config>::new_experimental(pinned, vk).expect("explicit opt-in");
    verifier.verify(&proof).expect("verified under the experimental profile");
}

/// Root-shaped toy proofs (one Fibonacci trace filling stacked height 2^20) under both profiles
/// at rate 1/8 and 1/64: bytes and prove time on this machine (CPU reference engine).
#[test]
#[ignore]
fn root_profiles_measure() {
    fn run<SC: PqConfig>(name: &str, params: SystemParams) {
        let engine = PqRefEngine::<SC>::new(params);
        let fx = FibFixture::new(0, 1, 1 << 19);
        let (pk, vk) = fx.keygen(&engine);
        let t = Instant::now();
        let proof = fx.prove(&engine, &pk);
        let prove_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        engine.verify(&vk, &proof).unwrap();
        let verify_s = t.elapsed().as_secs_f64();
        eprintln!(
            "{name}: {} bytes, prove {prove_s:.2} s, verify {verify_s:.3} s",
            proof.encode_to_vec().unwrap().len()
        );
    }
    for log_blowup in [3usize, 6] {
        run::<Pq128RootConfig>(
            &format!("unique/sha3-512, rate 1/{}", 1 << log_blowup),
            pq_root_params_with_blowup(log_blowup).unwrap(),
        );
        run::<Pq128RootD52Config>(
            &format!("{PQ_JOHNSON_M2_D52}, rate 1/{}", 1 << log_blowup),
            pq_root_params_johnson_m2_d52(log_blowup).unwrap(),
        );
    }
}

//! z0 fork: the app preset with WHIR folding factor 2.
//!   cargo test --release -p openvm-stark-sdk --features pq128 --test pq_fold2_preset -- --nocapture
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    codec::{Decode, Encode},
    p3_field::PrimeCharacteristicRing,
    proof::Proof,
    soundness::pq::{PqTarget, PqWorkload},
    test_utils::{FibFixture, InteractionsFixture11, TestFixture},
    StarkEngine, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{
    estimate, pq_app_params, pq_app_params_fold2, pq_app_params_fold2_johnson_m2,
    whir_round_query_bits, Ef10, Pq128InnerConfig, PqRefEngine, F, PQ_FOLD2_K_WHIR,
};

type SC = Pq128InnerConfig;

fn queries(p: &openvm_stark_backend::SystemParams) -> Vec<usize> {
    p.whir.rounds.iter().map(|r| r.num_queries).collect()
}

#[test]
fn fold2_preset_is_the_speed_preset_with_another_folding_factor() {
    for lsh in [12usize, 16, 20, 22, 24] {
        let p = pq_app_params_fold2(lsh).expect("fold2 preset");
        let base = pq_app_params(lsh).expect("speed preset");
        assert_eq!(p.whir.k, PQ_FOLD2_K_WHIR);
        assert_eq!(p.whir.proximity, WhirProximityStrategy::UniqueDecoding);
        assert_eq!(
            p.logup.pow_bits + p.whir.mu_pow_bits + p.whir.folding_pow_bits + p.whir.query_phase_pow_bits,
            0
        );
        assert_eq!(
            (p.log_blowup, p.l_skip, p.n_stack, p.w_stack, p.max_constraint_degree),
            (base.log_blowup, base.l_skip, base.n_stack, base.w_stack, base.max_constraint_degree)
        );
        assert_eq!(p.logup, base.logup);
        assert_eq!(p.whir.rounds[0], base.whir.rounds[0]);
        assert!(p.log_final_poly_len() <= 12);
    }
}

#[test]
fn fold2_preset_keeps_every_estimator_term_of_the_speed_preset() {
    for lsh in [12usize, 16, 20, 22, 24] {
        let p = pq_app_params_fold2(lsh).unwrap();
        let base = pq_app_params(lsh).unwrap();
        let e = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        let b = estimate::<SC>(&base, PqWorkload::app_family(&base), PqTarget::QROM_128);
        assert!(e.meets_target(), "{e}");
        eprintln!(
            "log stacked height {lsh}: fold2 queries {:?} bits {:.2?}, speed preset {:?} bits {:.2?}; \
             rbr {:.2} / {:.2}, whir {:.2} / {:.2}, security {:.2} / {:.2}",
            queries(&p),
            whir_round_query_bits(&p),
            queries(&base),
            whir_round_query_bits(&base),
            e.rbr_bits,
            b.rbr_bits,
            e.whir_bits,
            b.whir_bits,
            e.security_bits,
            b.security_bits,
        );
        let floor = whir_round_query_bits(&base)[0];
        assert!(whir_round_query_bits(&p).iter().all(|&bits| bits >= floor));
        assert!(e.rbr_bits >= b.rbr_bits, "rbr {} < {}", e.rbr_bits, b.rbr_bits);
        assert!(e.whir_bits >= b.whir_bits, "whir {} < {}", e.whir_bits, b.whir_bits);
        assert!(e.security_bits >= b.security_bits);
        assert!(e.logup_bits >= b.logup_bits);
        assert!(e.gkr_bits >= b.gkr_bits);
        assert!(e.zerocheck_bits >= b.zerocheck_bits);
        assert!(e.constraint_batching_bits >= b.constraint_batching_bits);
        assert!(e.stacked_reduction_bits >= b.stacked_reduction_bits);
        #[cfg(feature = "zk")]
        assert!(e.zk_masking_bits >= b.zk_masking_bits);
        assert_eq!(e.merkle_security_bits, b.merkle_security_bits);
        assert_eq!(e.transcript_security_bits, b.transcript_security_bits);
    }
    assert_eq!(queries(&pq_app_params_fold2(20).unwrap()), [384, 314, 286, 273]);
}

#[test]
fn fold2_preset_proves_verifies_and_refuses_tampering() {
    // 2^14 gives two WHIR rounds, so a later-round codeword is opened too.
    let params = pq_app_params_fold2(14).unwrap();
    assert_eq!(params.whir.rounds.len(), 2);
    let engine = PqRefEngine::<SC>::new(params);
    for (vk, proof) in [
        FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine),
        InteractionsFixture11.keygen_and_prove(&engine),
    ] {
        engine.verify(&vk, &proof).expect("fold2 proof verifies");
        let bytes = proof.encode_to_vec().unwrap();
        let decoded = Proof::<SC>::decode_from_bytes(&bytes).expect("decodes");
        engine.verify(&vk, &decoded).expect("decoded proof verifies");
        eprintln!("fold2 toy proof: {} bytes", bytes.len());

        let w = &proof.whir_proof;
        assert_eq!(w.initial_round_opened_rows[0][0].len(), 1 << PQ_FOLD2_K_WHIR);
        assert_eq!(w.codeword_opened_values[0][0].len(), 1 << PQ_FOLD2_K_WHIR);

        let mut bad = proof.clone();
        bad.whir_proof.initial_round_opened_rows[0][0][0][0] += F::ONE;
        assert!(engine.verify(&vk, &bad).is_err(), "changed opened row");

        let mut bad = proof.clone();
        bad.whir_proof.codeword_opened_values[0][0][0] += Ef10::ONE;
        assert!(engine.verify(&vk, &bad).is_err(), "changed codeword value");

        let mut bad = proof.clone();
        let last = bad.whir_proof.initial_round_merkle_proofs[0][0].len() - 1;
        bad.whir_proof.initial_round_merkle_proofs[0][0][last] = bad.whir_proof.initial_round_merkle_proofs[0][1][0];
        assert!(engine.verify(&vk, &bad).is_err(), "changed Merkle path");

        let mut bad = proof.clone();
        bad.whir_proof.final_poly[0] += Ef10::ONE;
        assert!(engine.verify(&vk, &bad).is_err(), "changed final polynomial");

        let mut bad = proof.clone();
        bad.whir_proof.codeword_opened_values[0].pop();
        assert!(engine.verify(&vk, &bad).is_err(), "one query fewer");

        // A proof of the speed preset is not a proof under this key.
        let mut flipped = bytes.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 1;
        match Proof::<SC>::decode_from_bytes(&flipped) {
            Ok(p) => assert!(engine.verify(&vk, &p).is_err(), "flipped byte"),
            Err(_) => {}
        }
    }
}

#[test]
fn a_speed_preset_proof_fails_under_the_fold2_key() {
    let fold2 = PqRefEngine::<SC>::new(pq_app_params_fold2(14).unwrap());
    let speed = PqRefEngine::<SC>::new(pq_app_params(14).unwrap());
    let fx = FibFixture::new(0, 1, 1 << 6);
    let (vk2, _) = fx.keygen_and_prove(&fold2);
    let (vk4, proof4) = fx.keygen_and_prove(&speed);
    speed.verify(&vk4, &proof4).expect("speed proof under its key");
    assert!(fold2.verify(&vk2, &proof4).is_err());
}

/// The experimental Johnson-regime preset: fewer queries after round 0, the target met only
/// under the list-decoding bound, and proofs that verify and are refused when changed.
#[test]
fn johnson_preset_is_list_decoding_after_round_0() {
    let p = pq_app_params_fold2_johnson_m2(20).expect("johnson preset");
    let base = pq_app_params_fold2(20).unwrap();
    assert_eq!(p.whir.proximity, WhirProximityStrategy::SplitUniqueList { m: 2, list_start_round: 1 });
    assert_eq!(p.whir.rounds[0], base.whir.rounds[0]);
    assert!(queries(&p)[1..].iter().zip(&queries(&base)[1..]).all(|(a, b)| a < b));
    let e = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
    assert!(e.meets_target(), "{e}");
    let floor = whir_round_query_bits(&base)[0];
    assert!(whir_round_query_bits(&p).iter().all(|&bits| bits >= floor));
    eprintln!(
        "johnson m=2 at 2^20: queries {:?} bits {:.2?}; rbr {:.2}, whir {:.2}, logup {:.2}, security {:.2}",
        queries(&p),
        whir_round_query_bits(&p),
        e.rbr_bits,
        e.whir_bits,
        e.logup_bits,
        e.security_bits
    );

    let engine = PqRefEngine::<SC>::new(pq_app_params_fold2_johnson_m2(14).unwrap());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("johnson proof verifies");
    let mut bad = proof.clone();
    bad.whir_proof.codeword_opened_values[0][0][0] += Ef10::ONE;
    assert!(engine.verify(&vk, &bad).is_err());
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[0][0][0][0] += F::ONE;
    assert!(engine.verify(&vk, &bad).is_err());
    let fold2 = PqRefEngine::<SC>::new(pq_app_params_fold2(14).unwrap());
    let (vk2, _) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&fold2);
    assert!(fold2.verify(&vk2, &proof).is_err(), "a johnson proof is not a proof under the proven preset");
}

/// The list-decoding preset: every round in the Johnson regime at rate 1/4, final polynomial
/// 2^10, fewer queries than the proven preset in every round, codewords of the same size, and
/// proofs that verify, are refused when changed and are not proofs under the proven preset.
#[test]
fn list_preset_has_fewer_queries_at_the_same_rate() {
    use openvm_stark_sdk::config::pq::{pq_app_params_fold2_list, PQ_LIST_M};
    for lsh in [14usize, 20, 22] {
        let p = pq_app_params_fold2_list(lsh, PQ_LIST_M).expect("list preset");
        let base = pq_app_params_fold2(lsh).unwrap();
        assert_eq!(p.whir.proximity, WhirProximityStrategy::ListDecoding { m: PQ_LIST_M });
        assert_eq!((p.log_blowup, p.whir.k, p.n_stack), (base.log_blowup, base.whir.k, base.n_stack));
        assert_eq!(p.log_final_poly_len(), 10);
        assert!(queries(&p).iter().zip(&queries(&base)).all(|(a, b)| a < b));
        assert!(whir_round_query_bits(&p).iter().all(|&bits| bits >= 261.0));
        let e = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        assert!(e.meets_target(), "{e}");
        if lsh == 20 {
            assert_eq!(queries(&p), [315, 197, 143, 113, 93]);
        }
        eprintln!(
            "list m={PQ_LIST_M} at 2^{lsh}: queries {:?} bits {:.2?}; rbr {:.2}, whir {:.2}, security {:.2}",
            queries(&p),
            whir_round_query_bits(&p),
            e.rbr_bits,
            e.whir_bits,
            e.security_bits
        );
    }
    let engine = PqRefEngine::<SC>::new(pq_app_params_fold2_list(14, PQ_LIST_M).unwrap());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("list proof verifies");
    let mut bad = proof.clone();
    bad.whir_proof.codeword_opened_values[0][0][0] += Ef10::ONE;
    assert!(engine.verify(&vk, &bad).is_err());
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[0][0][0][0] += F::ONE;
    assert!(engine.verify(&vk, &bad).is_err());
    let fold2 = PqRefEngine::<SC>::new(pq_app_params_fold2(14).unwrap());
    let (vk2, _) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&fold2);
    assert!(fold2.verify(&vk2, &proof).is_err(), "a list proof is not a proof under the proven preset");
}

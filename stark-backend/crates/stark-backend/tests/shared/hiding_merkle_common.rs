// z0 fork, ZK milestone 1: tests for salted (hiding) Merkle commitments.
//
// Included by `stark-backend/tests/hiding_merkle.rs` (reference engine) and
// `cpu-backend/tests/hiding_merkle.rs` (optimized CPU engine). Expects `Engine` (a
// `StarkEngine<SC = BabyBearPoseidon2Config>`) to be in scope.
//
// Scope: these tests check that (a) proofs with salted leaves verify, (b) the salt is fresh per
// proof, so commitment roots and the Merkle siblings of unopened query groups no longer repeat for
// a repeated witness, (c) the verifier rejects any change to a salt or to its pinned shape, and
// (d) the salts look uniform. They do NOT test zero knowledge: opened rows, sumcheck messages and
// column openings remain witness-dependent until the masking milestones.

use openvm_stark_backend::{
    codec::{Decode, Encode},
    proof::Proof,
    test_utils::{default_test_params_small, CachedFixture11, FibFixture, TestFixture},
    StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::baby_bear_poseidon2::{BabyBearPoseidon2Config, F};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

type SC = BabyBearPoseidon2Config;

fn fib_proof(engine: &Engine, n: usize) -> (openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<SC>, Proof<SC>) {
    FibFixture::new(0, 1, n).keygen_and_prove(engine)
}

#[test]
fn hiding_proof_verifies_and_carries_pinned_salt_shapes() {
    let engine = Engine::new(default_test_params_small());
    let (vk, proof) = fib_proof(&engine, 1 << 8);
    engine.verify(&vk, &proof).expect("hiding proof must verify");

    let w = &proof.whir_proof;
    let salt = <SC as StarkProtocolConfig>::MERKLE_SALT_ELEMS;
    assert!(salt >= 5, "salt must carry >= 128 bits for BabyBear");
    // Commitment 0 is the common main trace: salted.
    assert!(!w.initial_round_salts[0].is_empty());
    assert!(w.initial_round_salts[0].iter().all(|s| s.len() == salt));
    // WHIR codeword commitments: salted in EF units.
    let d = <SC as StarkProtocolConfig>::D_EF;
    for round in &w.codeword_salts {
        assert!(round.iter().all(|s| s.len() == salt.div_ceil(d)));
    }
}

#[test]
fn public_commitments_stay_unsalted_and_deterministic() {
    // Cached traces are committed with `commit` (public, deterministic): two proofs share the
    // cached commitment while the common main commitment is fresh.
    let engine = Engine::new(default_test_params_small());
    let fx = CachedFixture11::new(engine.config().clone());
    let (vk, p1) = fx.keygen_and_prove(&engine);
    let (_, p2) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &p1).unwrap();
    engine.verify(&vk, &p2).unwrap();
    assert_ne!(p1.common_main_commit, p2.common_main_commit);
    for w in [&p1.whir_proof, &p2.whir_proof] {
        for commit_salts in &w.initial_round_salts[1..] {
            assert!(commit_salts.iter().all(|s| s.is_empty()));
        }
    }
}

#[test]
fn repeated_witness_gives_fresh_commitments() {
    let engine = Engine::new(default_test_params_small());
    let (pk, vk) = FibFixture::new(0, 1, 1 << 8).keygen(&engine);
    let fx = FibFixture::new(0, 1, 1 << 8);
    let p1 = fx.prove(&engine, &pk);
    let p2 = fx.prove(&engine, &pk);
    engine.verify(&vk, &p1).unwrap();
    engine.verify(&vk, &p2).unwrap();
    // Same witness, same statement: roots, codeword roots and all Merkle siblings differ.
    assert_ne!(p1.common_main_commit, p2.common_main_commit);
    if !p1.whir_proof.codeword_commits.is_empty() {
        assert_ne!(p1.whir_proof.codeword_commits, p2.whir_proof.codeword_commits);
    }
    assert_ne!(
        p1.whir_proof.initial_round_salts,
        p2.whir_proof.initial_round_salts
    );
}

#[test]
fn tampered_salt_is_rejected() {
    let engine = Engine::new(default_test_params_small());
    let (vk, proof) = fib_proof(&engine, 1 << 8);

    let mut bad = proof.clone();
    bad.whir_proof.initial_round_salts[0][0][0] += F::ONE;
    assert!(engine.verify(&vk, &bad).is_err(), "initial salt change accepted");

    if !proof.whir_proof.codeword_salts.is_empty() && !proof.whir_proof.codeword_salts[0].is_empty() {
        let mut bad = proof.clone();
        bad.whir_proof.codeword_salts[0][0][0] += <SC as StarkProtocolConfig>::EF::ONE;
        assert!(engine.verify(&vk, &bad).is_err(), "codeword salt change accepted");
    }

    // Shape pinning: dropping a salt element, or stripping salts entirely, is rejected.
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_salts[0][0].pop();
    assert!(engine.verify(&vk, &bad).is_err(), "short salt accepted");
    let mut bad = proof.clone();
    for s in bad.whir_proof.initial_round_salts[0].iter_mut() {
        s.clear();
    }
    assert!(engine.verify(&vk, &bad).is_err(), "unsalted main commitment accepted");
}

#[test]
fn codec_roundtrip_with_salts() {
    let engine = Engine::new(default_test_params_small());
    let (vk, proof) = fib_proof(&engine, 1 << 8);
    let mut bytes = Vec::new();
    proof.encode(&mut bytes).unwrap();
    let decoded = Proof::<SC>::decode(&mut bytes.as_slice()).unwrap();
    assert_eq!(decoded, proof);
    engine.verify(&vk, &decoded).unwrap();
}

/// Coarse uniformity check of the salt stream: per-bit frequencies of the low 30 bits over all
/// opened salts of a few proofs. Bias here would mean a broken sampler (e.g. a constant seed).
#[test]
fn salts_look_uniform() {
    let engine = Engine::new(default_test_params_small());
    let (pk, _vk) = FibFixture::new(0, 1, 1 << 8).keygen(&engine);
    let fx = FibFixture::new(0, 1, 1 << 8);
    let mut counts = [0u64; 30];
    let mut n = 0u64;
    for _ in 0..4 {
        let p = fx.prove(&engine, &pk);
        for s in p.whir_proof.initial_round_salts[0].iter().flatten() {
            let v = s.as_canonical_u32();
            for (b, c) in counts.iter_mut().enumerate() {
                *c += ((v >> b) & 1) as u64;
            }
            n += 1;
        }
    }
    assert!(n >= 200, "too few salt samples: {n}");
    // BabyBear p = 15 * 2^27 + 1: bits 0..26 of a uniform element are ~unbiased.
    for (b, &c) in counts.iter().enumerate().take(27) {
        let mean = n as f64 / 2.0;
        let sd = (n as f64 / 4.0).sqrt();
        assert!(((c as f64) - mean).abs() < 6.0 * sd, "bit {b}: {c} of {n}");
    }
}

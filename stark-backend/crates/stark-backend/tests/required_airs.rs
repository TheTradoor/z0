//! z0 fork (CRYPTO-AUDIT C-1): `StarkEngine::keygen` makes every AIR required, so a proof that
//! leaves one out is refused.
//!
//! Run: `cargo test --release -p openvm-stark-backend --features zk,openvm-stark-sdk/zk --test required_airs`
#![cfg(feature = "zk")]

use std::panic::{catch_unwind, AssertUnwindSafe};

use openvm_stark_backend::{
    test_utils::{default_test_params_small, FibFixture, TestFixture},
    StarkEngine,
};
use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2RefEngine;

#[test]
fn keygen_requires_every_air() {
    let engine: BabyBearPoseidon2RefEngine = BabyBearPoseidon2RefEngine::new(default_test_params_small());
    let fx = FibFixture::new_with_num_airs(0, 1, 16, 3);
    let (pk, vk) = engine.keygen(&fx.airs());
    assert!(vk.inner.per_air.iter().all(|a| a.is_required));
    let proof = fx.prove(&engine, &pk);
    engine.verify(&vk, &proof).expect("every AIR present");
    for i in 0..3 {
        let mut p = proof.clone();
        p.trace_vdata[i] = None;
        p.public_values[i].clear();
        assert!(engine.verify(&vk, &p).is_err(), "AIR {i} left out");
    }

    let absent = FibFixture::new_with_num_airs(0, 1, 16, 3).with_empty_air_indices(vec![1]);
    if let Ok(p) = catch_unwind(AssertUnwindSafe(|| absent.prove(&engine, &pk))) {
        assert!(engine.verify(&vk, &p).is_err(), "a prover that leaves AIR 1 out");
    }

    // The upstream (optional) key still accepts the absence.
    let (opk, ovk) = engine.keygen_optional(&fx.airs());
    assert!(ovk.inner.per_air.iter().all(|a| !a.is_required));
    engine.verify(&ovk, &absent.prove(&engine, &opk)).expect("optional key");
}

//! z0 fork, M5: one preprocessed commitment shared by all AIRs (feature `shared-preprocessed`).
#![cfg(all(feature = "shared-preprocessed", not(feature = "zk")))]

use itertools::Itertools;
use openvm_stark_backend::{
    codec::{Decode, Encode},
    proof::Proof,
    test_utils::{
        FibFixture, InteractionsFixture11, MixtureFixture, MixtureFixtureEnum,
        PreprocessedFibFixture, TestFixture,
    },
    StarkEngine, SystemParams,
};
use openvm_stark_sdk::config::baby_bear_poseidon2::*;
use p3_field::PrimeCharacteristicRing;

type SC = BabyBearPoseidon2Config;

fn sels(n: usize) -> Vec<bool> {
    (0..n).map(|i| i % 3 != 0).collect_vec()
}

fn fixture() -> MixtureFixture<SC> {
    MixtureFixture::new(vec![
        MixtureFixtureEnum::PreprocessedFibFixture(PreprocessedFibFixture::new(0, 1, sels(32))),
        MixtureFixtureEnum::FibFixture(FibFixture::new(0, 1, 64)),
        MixtureFixtureEnum::PreprocessedFibFixture(PreprocessedFibFixture::new(1, 1, sels(64))),
        MixtureFixtureEnum::InteractionsFixture11(InteractionsFixture11),
        MixtureFixtureEnum::PreprocessedFibFixture(PreprocessedFibFixture::new(2, 3, sels(16))),
    ])
}

#[test]
fn shared_preprocessed_commitment_proves_and_verifies() {
    let params = SystemParams::new_for_testing(7);
    let engine: BabyBearPoseidon2RefEngine = BabyBearPoseidon2RefEngine::new(params);
    let fx = fixture();
    let (pk, vk) = fx.keygen(&engine);

    // One commitment for the three preprocessed traces, with distinct matrix indices.
    let prep: Vec<_> = vk.inner.per_air.iter().filter_map(|v| v.preprocessed_data.as_ref()).collect();
    assert_eq!(prep.len(), 3);
    assert!(prep.iter().all(|p| p.commit == prep[0].commit));
    let mut idx = prep.iter().map(|p| p.mat_index()).collect_vec();
    idx.sort();
    assert_eq!(idx, vec![0, 1, 2]);

    let proof = fx.prove(&engine, &pk);
    engine.verify(&vk, &proof).expect("shared-preprocessed proof verifies");
    // WHIR opens two commitments: the common main and the shared preprocessed one.
    assert_eq!(proof.whir_proof.initial_round_opened_rows.len(), 2);
    assert_eq!(proof.stacking_proof.stacking_openings.len(), 2);

    let bytes = proof.encode_to_vec().unwrap();
    let back = Proof::<SC>::decode_from_bytes(&bytes).unwrap();
    engine.verify(&vk, &back).expect("decoded proof verifies");

    // A wrong preprocessed column opening is refused.
    let mut bad = proof.clone();
    let (air, part) = bad
        .batch_constraint_proof
        .column_openings
        .iter()
        .enumerate()
        .find_map(|(t, parts)| (parts.len() > 1).then_some((t, 1)))
        .unwrap();
    bad.batch_constraint_proof.column_openings[air][part][0] += <SC as openvm_stark_backend::StarkProtocolConfig>::EF::ONE;
    assert!(engine.verify(&vk, &bad).is_err());

    // An absent AIR with a preprocessed trace is refused by the proof shape.
    let mut absent = proof.clone();
    let air_id = vk.inner.per_air.iter().position(|v| v.preprocessed_data.is_some()).unwrap();
    absent.trace_vdata[air_id] = None;
    absent.public_values[air_id].clear();
    assert!(engine.verify(&vk, &absent).is_err());
}

//! z0 fork: proof bytes of the CPU prover with fixed ZK randomness and salts. Prover memory work
//! must leave them unchanged; a change of the preset or the wire format changes the digests.
//!   cargo test --release -p openvm-stark-sdk --features zk,shared-preprocessed,compact-proof,packed-proof --test pq_prove_bytes
#![cfg(all(feature = "zk", feature = "pq128"))]

use openvm_stark_backend::{
    codec::Encode,
    test_utils::{FibFixture, InteractionsFixture11, PreprocessedFibFixture, TestFixture},
    zk::protocol::test_hooks,
    StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params_fold2, Pq128InnerConfig, PqCpuEngine};
use sha3::{Digest, Sha3_256};

type SC = Pq128InnerConfig;

fn digest<F: TestFixture<SC>>(engine: &PqCpuEngine<SC>, fx: &F, seed: u64) -> String {
    test_hooks::set_mask_seed(Some(seed));
    let (vk, proof) = fx.keygen_and_prove(engine);
    test_hooks::set_mask_seed(None);
    engine.verify(&vk, &proof).expect("proof verifies");
    let bytes = proof.encode_to_vec().unwrap();
    Sha3_256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn fixed_seed_proofs_have_the_recorded_bytes() {
    let engine = PqCpuEngine::<SC>::new(pq_app_params_fold2(14).unwrap());
    let sels: Vec<bool> = (0..1 << 12).map(|i| i % 3 != 0).collect();
    let got = [
        digest(&engine, &FibFixture::new_with_num_airs(0, 1, 1 << 13, 3), 11),
        digest(&engine, &InteractionsFixture11, 12),
        digest(&engine, &PreprocessedFibFixture::new(0, 1, sels), 13),
    ];
    let again = digest(&engine, &InteractionsFixture11, 12);
    assert_eq!(again, got[1], "same seed, same bytes");
    for (i, d) in got.iter().enumerate() {
        eprintln!("fixture {i}: {d}");
    }
    assert_eq!(got, RECORDED);
}

const RECORDED: [&str; 3] = [
    "e650546b17e24478fcc8c127c8aa9a47ce5c5d34ddc51eb12b7b71c4db960baa",
    "cca8510430fc1652647c27e38c42fd0b35872bbd085721b4e6cdbcc58c9b2b3f",
    "d7ba36932f299402295dae6c14840d4985e2072ea90ae0b4db42b9e9b81b6f9f",
];

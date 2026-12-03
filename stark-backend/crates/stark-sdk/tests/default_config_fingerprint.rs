//! z0 fork: fingerprint of a deterministic proof under the upstream default configuration
//! (BabyBear^4, Poseidon2-16, CPU engine and reference engine). Used to check that the `pq128`
//! feature (and the vendored Plonky3 crates) leave the default configuration byte-identical:
//! the printed digests must be equal with and without `--features pq128` and equal to the digests
//! of the M1 tree (commit 44240cb). Run with `RAYON_NUM_THREADS=1` (proof-of-work witnesses are
//! found by a parallel `find_any`, so multi-threaded proofs differ run to run) and
//! `-- --nocapture`.
#![cfg(not(feature = "hiding-merkle"))]

use openvm_stark_backend::{
    codec::Encode,
    test_utils::{default_test_params_small, FibFixture, InteractionsFixture11, TestFixture},
    StarkEngine,
};
use openvm_stark_sdk::config::{
    app_params_with_100_bits_security,
    baby_bear_poseidon2::{BabyBearPoseidon2CpuEngine, BabyBearPoseidon2RefEngine, DuplexSponge},
};
use sha3::{Digest, Sha3_256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn default_config_proof_fingerprint() {
    let mut h = Sha3_256::new();
    for params in [default_test_params_small(), app_params_with_100_bits_security(12)] {
        let cpu = <BabyBearPoseidon2CpuEngine as StarkEngine>::new(params.clone());
        let (vk, proof) = FibFixture::new(0, 1, 1 << 10).keygen_and_prove(&cpu);
        h.update(vk.pre_hash.iter().flat_map(|x| x.to_string().into_bytes()).collect::<Vec<u8>>());
        h.update(proof.encode_to_vec().unwrap());
        let (_, proof) = InteractionsFixture11.keygen_and_prove(&cpu);
        h.update(proof.encode_to_vec().unwrap());
        let reference = BabyBearPoseidon2RefEngine::<DuplexSponge>::new(params);
        let (_, proof) = FibFixture::new(0, 1, 1 << 10).keygen_and_prove(&reference);
        h.update(proof.encode_to_vec().unwrap());
    }
    println!("DEFAULT_CONFIG_FINGERPRINT {}", hex(&h.finalize()));
}

//! The Poseidon2-24 sponge AIR equals the native inner hasher and proves under the PQ engine.

use std::sync::Arc;

use openvm_stark_backend::{
    hasher::MerkleHasher,
    hasher_p24::{p24_merkle_hasher, P24Digest},
    p3_field::PrimeCharacteristicRing,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::TestFixture,
    AirRef, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_recursion::poseidon2_24::{sponge_rows, sponge_trace, P24SpongeAir, SpongeHash, DIGEST};

type SC = Pq128InnerConfig;

fn random_hashes(seed: u64, n: usize) -> Vec<SpongeHash> {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..n)
        .map(|i| {
            let (tag, len) = if i % 3 == 2 { (1, 2 * DIGEST) } else { (0, rng.random_range(1..=40)) };
            SpongeHash { tag, input: (0..len).map(|_| BabyBear::from_u32(rng.random_range(0..2_013_265_921))).collect() }
        })
        .collect()
}

fn shapes(h: &[SpongeHash]) -> Vec<(u32, usize)> {
    h.iter().map(|h| (h.tag, h.input.len())).collect()
}

#[test]
fn sponge_digests_equal_native_hasher() {
    let hasher = p24_merkle_hasher();
    let hashes = random_hashes(1, 60);
    let rows = sponge_rows(&shapes(&hashes)).next_power_of_two();
    let (_, digests) = sponge_trace(&hashes, rows.trailing_zeros() as usize);
    for (h, d) in hashes.iter().zip(&digests) {
        let native: P24Digest = if h.tag == 0 {
            hasher.hash_slice(&h.input)
        } else {
            let left: P24Digest = h.input[..DIGEST].try_into().unwrap();
            let right: P24Digest = h.input[DIGEST..].try_into().unwrap();
            hasher.compress(left, right)
        };
        assert_eq!(*d, native);
    }
}

struct SpongeFixture {
    hashes: Vec<SpongeHash>,
    log_rows: usize,
    tamper: bool,
}

impl TestFixture<SC> for SpongeFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        vec![Arc::new(P24SpongeAir::new(&shapes(&self.hashes), self.log_rows))]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let (mut trace, _) = sponge_trace(&self.hashes, self.log_rows);
        if self.tamper {
            // Change an absorbed value of the second row without recomputing its permutation.
            let w = trace.width;
            trace.values[w + z0_recursion::poseidon2_24::BLOCK] += BabyBear::ONE;
        }
        ProvingContext::new(vec![(0, AirProvingContext::simple(ColMajorMatrix::from_row_major(&trace), vec![]))])
    }
}

fn fixture(tamper: bool) -> SpongeFixture {
    let hashes = random_hashes(2, 20);
    let rows = sponge_rows(&shapes(&hashes)).next_power_of_two();
    SpongeFixture { hashes, log_rows: rows.trailing_zeros() as usize, tamper }
}

#[test]
fn sponge_air_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(12).unwrap()));
    let (vk, proof) = fixture(false).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("sponge AIR proof verifies");
}

#[test]
fn tampered_absorbed_value_is_refused() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(12).unwrap()));
    let fx = fixture(true);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    assert!(!matches!(result, Ok(true)), "a tampered sponge trace must not verify");
}

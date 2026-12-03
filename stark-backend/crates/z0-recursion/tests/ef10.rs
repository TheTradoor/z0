//! BabyBear^10 helpers equal the native field, and the mul-add AIR proves under the PQ engine.

use std::sync::Arc;

use openvm_stark_backend::{
    p3_field::{Field, PrimeCharacteristicRing},
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::TestFixture,
    AirRef, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_recursion::ef10::{self, coeffs, from_coeffs, muladd_trace, Ef10, Ef10MulAddAir, COL_C, D};

type SC = Pq128InnerConfig;

fn random_ext(rng: &mut StdRng) -> Ef10 {
    let c: [BabyBear; D] = core::array::from_fn(|_| BabyBear::from_u32(rng.random_range(0..2_013_265_921)));
    from_coeffs(&c)
}

#[test]
fn helpers_equal_native_field() {
    let mut rng = StdRng::seed_from_u64(7);
    for _ in 0..200 {
        let (a, b) = (random_ext(&mut rng), random_ext(&mut rng));
        assert_eq!(from_coeffs(&ef10::mul(&coeffs(a), &coeffs(b))), a * b);
        assert_eq!(from_coeffs(&ef10::add(&coeffs(a), &coeffs(b))), a + b);
        assert_eq!(from_coeffs(&ef10::sub(&coeffs(a), &coeffs(b))), a - b);
        let s = BabyBear::from_u32(rng.random_range(0..2_013_265_921));
        assert_eq!(from_coeffs(&ef10::scale(&coeffs(a), &s)), a * s);
        assert_eq!(from_coeffs(&ef10::from_base(s)), Ef10::from(s));
    }
    assert_eq!(from_coeffs(&ef10::one::<BabyBear>()), Ef10::ONE);
    // X * X^9 = 11.
    let mut x = [BabyBear::ZERO; D];
    x[1] = BabyBear::ONE;
    let mut x9 = [BabyBear::ZERO; D];
    x9[9] = BabyBear::ONE;
    assert_eq!(ef10::mul(&x, &x9), ef10::from_base(BabyBear::from_u32(ef10::W)));
}

struct MulAddFixture {
    ops: Vec<(Ef10, Ef10, Ef10)>,
    tamper: bool,
}

impl TestFixture<SC> for MulAddFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        vec![Arc::new(Ef10MulAddAir)]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let log_rows = self.ops.len().next_power_of_two().trailing_zeros() as usize;
        let mut trace = muladd_trace(&self.ops, log_rows);
        if self.tamper {
            // A wrong product coefficient in the third row.
            let w = trace.width;
            trace.values[2 * w + COL_C + 4] += BabyBear::ONE;
        }
        ProvingContext::new(vec![(0, AirProvingContext::simple(ColMajorMatrix::from_row_major(&trace), vec![]))])
    }
}

fn fixture(tamper: bool) -> MulAddFixture {
    let mut rng = StdRng::seed_from_u64(8);
    let mut ops: Vec<(Ef10, Ef10, Ef10)> =
        (0..40).map(|_| (random_ext(&mut rng), random_ext(&mut rng), random_ext(&mut rng))).collect();
    // Inversions and a division, as rows of the same relation.
    for _ in 0..10 {
        let a = random_ext(&mut rng);
        ops.push((a, a.inverse(), Ef10::ZERO));
    }
    let (n, m) = (random_ext(&mut rng), random_ext(&mut rng));
    ops.push((n * m.inverse(), m, Ef10::ZERO));
    MulAddFixture { ops, tamper }
}

#[test]
fn inversion_rows_have_product_one() {
    let fx = fixture(false);
    let trace = muladd_trace(&fx.ops, 6);
    for r in 40..50 {
        let c: [BabyBear; D] = core::array::from_fn(|k| trace.values[r * trace.width + COL_C + k]);
        assert_eq!(c, ef10::one::<BabyBear>());
    }
}

#[test]
fn muladd_air_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(12).unwrap()));
    let (vk, proof) = fixture(false).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("mul-add AIR proof verifies");
}

#[test]
fn tampered_product_is_refused() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(12).unwrap()));
    let fx = fixture(true);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    assert!(!matches!(result, Ok(true)), "a wrong product must not verify");
}

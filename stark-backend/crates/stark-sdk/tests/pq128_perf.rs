//! z0 fork, ZK milestone 2 performance: micro-benchmarks of the extension-field-heavy LogUp-GKR
//! fractional sumcheck under BabyBear^4 (default) and BabyBear^10 (PQ), same inputs. Ignored;
//! run with `cargo test --release -p openvm-stark-sdk --features pq128 --test pq128_perf --
//! --ignored --nocapture`. Prints wall-clock times; the ratio is the quantity of interest.
#![cfg(feature = "pq128")]

use std::time::Instant;

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing},
    prover::fractional_sumcheck_gkr::{fractional_sumcheck, Frac},
};
use openvm_stark_sdk::config::{
    baby_bear_poseidon2::{default_duplex_sponge, BabyBearPoseidon2Config},
    pq::{p24_duplex_sponge, Pq128InnerConfig, F},
};

fn fracs<EF: Field + BasedVectorSpace<F>>(n: usize) -> Vec<Frac<EF>> {
    (0..n)
        .map(|i| {
            let c = |s: u64| {
                EF::from_basis_coefficients_fn(|j| {
                    F::from_u64((i as u64 * 2654435761 + j as u64 * 40503 + s) % 2013265921)
                })
            };
            Frac::new(c(1), c(7) + EF::ONE)
        })
        .collect()
}

#[test]
#[ignore]
fn gkr_fractional_sumcheck_ef4_vs_ef10() {
    for log_n in [16usize, 22, 24] {
        let n = 1 << log_n;
        let e4 = fracs(n);
        let mut ts = default_duplex_sponge();
        let t = Instant::now();
        let _ = fractional_sumcheck::<BabyBearPoseidon2Config, _>(&mut ts, &e4, false).unwrap();
        let t4 = t.elapsed().as_secs_f64();
        drop(e4);
        let e10 = fracs(n);
        let mut ts = p24_duplex_sponge();
        let t = Instant::now();
        let _ = fractional_sumcheck::<Pq128InnerConfig, _>(&mut ts, &e10, false).unwrap();
        let t10 = t.elapsed().as_secs_f64();
        println!("GKR 2^{log_n}: EF4 {t4:.3} s, EF10 {t10:.3} s, ratio {:.2}", t10 / t4);
    }
}

/// ZK-GKR (M3.2, ideal mask oracle) vs the plain fractional sumcheck, BabyBear^10, same leaves.
#[test]
#[ignore]
fn zk_gkr_overhead_ef10() {
    use openvm_stark_backend::zk::{
        gkr::{prove_zk_gkr, ZkGkrMasks},
        mask_vector::IdealLinearMaskOracle,
    };
    use rand::{rngs::StdRng, SeedableRng};
    for log_n in [16usize, 20] {
        let n = 1 << log_n;
        let mut leaves: Vec<Frac<openvm_stark_sdk::config::pq::Ef10>> = fracs(n);
        let partial: openvm_stark_sdk::config::pq::Ef10 =
            leaves[..n - 1].iter().map(|f| f.p * f.q.inverse()).sum();
        leaves[n - 1].p = -partial * leaves[n - 1].q;
        let mut ts = p24_duplex_sponge();
        let t = Instant::now();
        let _ = fractional_sumcheck::<Pq128InnerConfig, _>(&mut ts, &leaves, true).unwrap();
        let plain = t.elapsed().as_secs_f64();
        let mut rng = StdRng::seed_from_u64(1);
        let masks = ZkGkrMasks::sample::<F>(log_n, &mut rng);
        let mut ts = p24_duplex_sponge();
        let t = Instant::now();
        let _ = prove_zk_gkr::<Pq128InnerConfig, _, _>(&mut ts, &mut IdealLinearMaskOracle, &masks, &leaves).unwrap();
        let zk = t.elapsed().as_secs_f64();
        println!("GKR 2^{log_n} EF10: plain {plain:.3} s, ZK {zk:.3} s, ratio {:.2}", zk / plain);
    }
}

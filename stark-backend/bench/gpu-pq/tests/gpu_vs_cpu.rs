//! z0 GPU PQ: differential tests of the forked CUDA backend against the CPU implementations of
//! the same configuration. The configuration is the one the CUDA backend was compiled for:
//! default (BabyBear^4, Poseidon2-16) or, with `--features pq128`, `Pq128InnerConfig`
//! (BabyBear^10, Poseidon2-24 with 16-element digests).
//!
//! 1. Device extension-field arithmetic (mul, add, sub, inverse, pow, base mul) equals Plonky3's.
//! 2. Device Poseidon2 permutation equals Plonky3's (`default_babybear_poseidon2_{16,24}`).
//! 3. GPU Merkle trees (base and extension matrices, several rows-per-query) have the CPU roots.
//! 4. Whole proofs: GPU and CPU proofs of the same fixtures are byte-identical (all grinding off,
//!    so both are deterministic) and the GPU proof verifies with the CPU verifier.
//!
//! Run on Windows with the GPU (build environment: top of bench/gpu-pq/src/main.rs):
//! `cargo test --release --offline [--features pq128] -- --test-threads=1`

use openvm_cuda_backend::{
    field_test::{device_config, ext_op_gpu, poseidon2_permute_gpu, ExtOp},
    merkle_tree::MerkleTreeGpu,
    prelude::{Digest, D_EF, EF, F, SC, WIDTH},
    base::DeviceMatrix,
    GpuBackend,
};
use openvm_cuda_common::{
    common::get_device,
    copy::MemCopyH2D,
    stream::{CudaStream, GpuDeviceCtx, StreamGuard},
};
use openvm_stark_backend::{
    codec::Encode,
    hasher::MerkleHasher,
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32},
    prover::{stacked_pcs::MerkleTree, ColMajorMatrix},
    test_utils::{
        default_test_params_small, FibFixture, InteractionsFixture11, MixtureFixture,
        PreprocessedFibFixture, TestFixture,
    },
    StarkEngine, StarkProtocolConfig, SystemParams,
};
use p3_symmetric::Permutation;
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::sync::Arc;

#[cfg(not(feature = "pq128"))]
mod cfg {
    pub type GpuEngine = openvm_cuda_backend::BabyBearPoseidon2GpuEngine;
    pub type CpuEngine = openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2CpuEngine;
    pub fn perm() -> p3_baby_bear::Poseidon2BabyBear<16> {
        p3_baby_bear::default_babybear_poseidon2_16()
    }
    pub fn config(p: super::SystemParams) -> super::SC {
        super::SC::default_from_params(p)
    }
    pub const EXPECT: (usize, usize) = (16, 4);
}

#[cfg(feature = "pq128")]
mod cfg {
    pub type GpuEngine = openvm_cuda_backend::Pq128GpuEngine;
    pub type CpuEngine =
        openvm_stark_sdk::config::pq::PqCpuEngine<openvm_stark_sdk::config::pq::Pq128InnerConfig>;
    pub fn perm() -> p3_baby_bear::Poseidon2BabyBear<24> {
        openvm_stark_sdk::config::pq::p24_perm()
    }
    pub fn config(p: super::SystemParams) -> super::SC {
        super::SC::default_from_params(p)
    }
    pub const EXPECT: (usize, usize) = (24, 10);
}

fn ctx() -> GpuDeviceCtx {
    GpuDeviceCtx {
        device_id: get_device().unwrap() as u32,
        stream: StreamGuard::new(CudaStream::new_non_blocking().unwrap()),
    }
}

fn rand_ef(rng: &mut StdRng) -> EF {
    EF::from_basis_coefficients_fn(|_| F::from_u32(rng.random_range(0..F::ORDER_U32)))
}

fn edge_values() -> Vec<EF> {
    let mut v = vec![EF::ZERO, EF::ONE, -EF::ONE, EF::from(F::NEG_ONE)];
    // all coefficients p - 1 (maximal raw words: worst case for the delayed reduction)
    v.push(EF::from_basis_coefficients_fn(|_| F::NEG_ONE));
    // single high coefficient (exercises the X^D = W wrap-around)
    v.push(EF::from_basis_coefficients_fn(|i| if i == D_EF - 1 { F::NEG_ONE } else { F::ZERO }));
    v
}

#[test]
fn device_compiled_for_this_config() {
    assert_eq!(device_config(), cfg::EXPECT);
    assert_eq!(D_EF, cfg::EXPECT.1);
    assert_eq!(WIDTH, cfg::EXPECT.0);
}

#[test]
fn ext_field_ops_match_cpu() {
    let ctx = ctx();
    let mut rng = StdRng::seed_from_u64(7);
    let n = 1 << 16;
    let mut a: Vec<EF> = (0..n).map(|_| rand_ef(&mut rng)).collect();
    let mut b: Vec<EF> = (0..n).map(|_| rand_ef(&mut rng)).collect();
    for x in edge_values() {
        for y in edge_values() {
            a.push(x);
            b.push(y);
        }
    }
    let mul = ext_op_gpu(ExtOp::Mul, &a, &b, 0, &ctx).unwrap();
    let add = ext_op_gpu(ExtOp::Add, &a, &b, 0, &ctx).unwrap();
    let sub = ext_op_gpu(ExtOp::Sub, &a, &b, 0, &ctx).unwrap();
    let bmul = ext_op_gpu(ExtOp::BaseMul, &a, &b, 0, &ctx).unwrap();
    let inv = ext_op_gpu(ExtOp::Inv, &a, &b, 0, &ctx).unwrap();
    let pw = ext_op_gpu(ExtOp::Pow, &a, &b, 0x1234_5677, &ctx).unwrap();
    for i in 0..a.len() {
        assert_eq!(mul[i], a[i] * b[i], "mul {i}");
        assert_eq!(add[i], a[i] + b[i], "add {i}");
        assert_eq!(sub[i], a[i] - b[i], "sub {i}");
        let b0: F = b[i].as_basis_coefficients_slice()[0];
        assert_eq!(bmul[i], a[i] * b0, "base mul {i}");
        let expect_inv = a[i].try_inverse().unwrap_or(EF::ZERO);
        assert_eq!(inv[i], expect_inv, "inv {i}");
        if a[i] != EF::ZERO {
            assert_eq!(inv[i] * a[i], EF::ONE, "inv*a {i}");
        }
        assert_eq!(pw[i], a[i].exp_u64(0x1234_5677), "pow {i}");
    }
}

#[test]
fn poseidon2_permutation_matches_cpu() {
    let ctx = ctx();
    let perm = cfg::perm();
    let mut rng = StdRng::seed_from_u64(11);
    let mut states: Vec<[F; WIDTH]> = (0..4096)
        .map(|_| core::array::from_fn(|_| F::from_u32(rng.random_range(0..F::ORDER_U32))))
        .collect();
    states.push([F::ZERO; WIDTH]);
    states.push([F::NEG_ONE; WIDTH]);
    let gpu = poseidon2_permute_gpu(&states, &ctx).unwrap();
    for (i, s) in states.iter().enumerate() {
        let mut c = *s;
        perm.permute_mut(&mut c);
        assert_eq!(gpu[i], c, "state {i}");
    }
}

fn cpu_root<T: Field>(values: Vec<T>, width: usize, rows_per_query: usize) -> Digest
where
    T: openvm_stark_backend::p3_field::ExtensionField<F>,
{
    let config = cfg::config(default_test_params_small());
    let hasher = config.hasher();
    let m = ColMajorMatrix::new(values, width);
    let tree = MerkleTree::new(hasher, m, rows_per_query).unwrap();
    tree.root().unwrap()
}

#[test]
fn merkle_roots_match_cpu() {
    let ctx = ctx();
    let mut rng = StdRng::seed_from_u64(13);
    // widths: empty-remainder, partial rate block, multi-block; heights 2^1..2^12
    for &(width, log_h) in &[(1usize, 1usize), (3, 4), (8, 6), (13, 10), (37, 12)] {
        let h = 1 << log_h;
        for log_rpq in [0usize, 1, 2, 4] {
            if log_rpq > log_h {
                continue;
            }
            let rpq = 1 << log_rpq;
            // base field
            let vals: Vec<F> = (0..width * h)
                .map(|_| F::from_u32(rng.random_range(0..F::ORDER_U32)))
                .collect();
            let d = DeviceMatrix::new(Arc::new(vals.to_device_on(&ctx).unwrap()), h, width);
            let gpu = MerkleTreeGpu::<F, Digest>::new(d, rpq, false, &ctx).unwrap();
            assert_eq!(gpu.root(), cpu_root(vals, width, rpq), "base w={width} h={h} rpq={rpq}");
            // extension field
            let ev: Vec<EF> = (0..width * h).map(|_| rand_ef(&mut rng)).collect();
            let d = DeviceMatrix::new(Arc::new(ev.to_device_on(&ctx).unwrap()), h, width);
            let gpu = MerkleTreeGpu::<EF, Digest>::new(d, rpq, false, &ctx).unwrap();
            assert_eq!(gpu.root(), cpu_root(ev, width, rpq), "ext w={width} h={h} rpq={rpq}");
        }
    }
}

/// No grinding anywhere: GPU and CPU proofs are then deterministic functions of the input.
fn no_pow(mut p: SystemParams) -> SystemParams {
    p.logup.pow_bits = 0;
    p.whir.mu_pow_bits = 0;
    p.whir.query_phase_pow_bits = 0;
    p.whir.folding_pow_bits = 0;
    p
}

fn check_fixture<Fx: TestFixture<SC>>(name: &str, fx: &Fx, params: SystemParams) {
    let gpu = cfg::GpuEngine::new(params.clone());
    let cpu = cfg::CpuEngine::new(params);
    let (pk, vk) = fx.keygen(&gpu);
    let gpu_proof = fx.prove(&gpu, &pk);
    gpu.verify(&vk, &gpu_proof)
        .unwrap_or_else(|e| panic!("{name}: GPU proof rejected by the CPU verifier: {e:?}"));
    let cpu_proof = fx.prove(&cpu, &pk);
    cpu.verify(&vk, &cpu_proof).unwrap();
    let g = gpu_proof.encode_to_vec().unwrap();
    let c = cpu_proof.encode_to_vec().unwrap();
    let first_diff = g.iter().zip(&c).position(|(x, y)| x != y);
    assert!(
        g == c,
        "{name}: GPU and CPU proofs differ (len {} vs {}, first diff at byte {:?})",
        g.len(),
        c.len(),
        first_diff
    );
    // The trace commitment is the first thing the transcript binds; identical proofs imply equal
    // commitments, digests and every sumcheck / WHIR message.
}

// Salted (hiding) builds: salts come from the OS CSPRNG on both sides, so whole proofs differ;
// see gpu_hiding_zk.rs.
#[cfg(not(feature = "hiding"))]
#[test]
fn proofs_identical_small_params() {
    let p = no_pow(default_test_params_small());
    check_fixture("fib", &FibFixture::new(0, 1, 1 << 10), p.clone());
    check_fixture("interactions11", &InteractionsFixture11, p.clone());
    check_fixture("preprocessed_fib", &PreprocessedFibFixture::new(7, 3, vec![true; 64]), p.clone());
    let mixture: MixtureFixture<SC> = MixtureFixture::standard(8, cfg::config(p.clone()));
    check_fixture("mixture", &mixture, p);
}

/// The production parameter presets of the configuration (pq_app_params in the PQ build; the
/// upstream 100-bit app params with grinding off in the default build).
#[cfg(not(feature = "hiding"))]
#[test]
fn proofs_identical_app_params() {
    #[cfg(feature = "pq128")]
    let p = openvm_stark_sdk::config::pq::pq_app_params(12).unwrap();
    #[cfg(not(feature = "pq128"))]
    let p = no_pow(openvm_stark_sdk::config::app_params_with_100_bits_security(12));
    check_fixture("fib_app", &FibFixture::new(0, 1, 1 << 12), p.clone());
    let mixture: MixtureFixture<SC> = MixtureFixture::standard(10, cfg::config(p.clone()));
    check_fixture("mixture_app", &mixture, p);
}

#[allow(dead_code)]
fn _assert_backend(_: GpuBackend) {}

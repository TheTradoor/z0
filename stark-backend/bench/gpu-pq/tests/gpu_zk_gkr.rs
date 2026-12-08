//! z0 GPU PQ: component test of the GPU zero-knowledge LogUp-GKR prover
//! (`openvm_cuda_backend::zk_gkr::prove_zk_gkr_steps_gpu`) against the host prover
//! (`openvm_stark_backend::zk::gkr::prove_zk_gkr_steps`): same leaves, same masks, same transcript
//! state; the steps (mask sums, every round message, claims, mask evaluations), the mask-vector
//! functionals, the leaf claims and points, and the transcript state afterwards must be
//! byte-identical. Covers host-only small trees and layers proven on the device.
#![cfg(feature = "pq128")]

use openvm_cuda_backend::{
    prelude::{EF, F, SC},
    zk_gkr::{prove_zk_gkr_steps_gpu, zk_gkr_leaves},
};
use openvm_cuda_common::{
    common::get_device,
    copy::MemCopyH2D,
    d_buffer::DeviceBuffer,
    stream::{CudaStream, GpuDeviceCtx, StreamGuard},
};
use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32},
    prover::fractional_sumcheck_gkr::Frac,
    zk::gkr::{prove_zk_gkr_steps, ZkGkrMasks},
    FiatShamirTranscript,
};
use rand::{rngs::StdRng, Rng, SeedableRng};

fn ctx() -> GpuDeviceCtx {
    GpuDeviceCtx {
        device_id: get_device().unwrap() as u32,
        stream: StreamGuard::new(CudaStream::new_non_blocking().unwrap()),
    }
}

fn rand_ef(rng: &mut StdRng) -> EF {
    EF::from_basis_coefficients_fn(|_| F::from_u32(rng.random_range(0..F::ORDER_U32)))
}

/// `2^r` leaves summing to zero: the second half negates the numerators of the first half.
fn zero_sum_leaves(r: usize, rng: &mut StdRng) -> Vec<Frac<EF>> {
    let half = 1usize << (r - 1);
    let first: Vec<Frac<EF>> = (0..half)
        .map(|_| Frac { p: rand_ef(rng), q: rand_ef(rng) })
        .collect();
    let mut v = first.clone();
    v.extend(first.iter().map(|f| Frac { p: -f.p, q: f.q }));
    v
}

fn check(r: usize, seed: u64) {
    let ctx = ctx();
    let mut rng = StdRng::seed_from_u64(seed);
    let leaves = zero_sum_leaves(r, &mut rng);
    let masks = ZkGkrMasks::<EF>::sample::<F>(r, &mut rng);
    let mut ts_cpu = openvm_stark_sdk::config::pq::p24_duplex_sponge();
    FiatShamirTranscript::<SC>::observe(&mut ts_cpu, F::from_u32(seed as u32));
    let mut ts_gpu = ts_cpu.clone();

    let (steps_c, func_c, out_c) = prove_zk_gkr_steps::<SC, _>(&mut ts_cpu, &masks, &leaves).unwrap();
    let d = leaves.to_device_on(&ctx).unwrap();
    let (steps_g, func_g, out_g) = prove_zk_gkr_steps_gpu::<SC, _>(&mut ts_gpu, &masks, d, &ctx).unwrap();

    assert_eq!(steps_g.len(), steps_c.len(), "R={r}");
    for (i, (g, c)) in steps_g.iter().zip(&steps_c).enumerate() {
        assert_eq!(g, c, "R={r} step {i}");
    }
    assert_eq!(func_g.len(), func_c.len());
    for (i, (g, c)) in func_g.iter().zip(&func_c).enumerate() {
        assert_eq!(g.weights, c.weights, "R={r} functional {i} weights");
        assert_eq!(g.value, c.value, "R={r} functional {i} value");
    }
    assert_eq!(out_g, out_c, "R={r} output");
    // the transcripts are in the same state
    let a: EF = FiatShamirTranscript::<SC>::sample_ext(&mut ts_gpu);
    let b: EF = FiatShamirTranscript::<SC>::sample_ext(&mut ts_cpu);
    assert_eq!(a, b, "R={r} transcript");
}

#[test]
fn zk_gkr_gpu_matches_host_small() {
    for r in 1..=6 {
        check(r, 100 + r as u64);
    }
}

#[test]
fn zk_gkr_gpu_matches_host_device_layers() {
    // layers l >= 10 (child tables of 2^11 nodes and more) run on the device
    for (r, seed) in [(11usize, 1u64), (12, 2), (15, 3), (18, 4)] {
        check(r, seed);
    }
}

#[test]
fn zk_gkr_leaves_layout() {
    // GPU GKR input layer -> host-prover leaf layout (alpha added, (0, alpha) padding)
    let ctx = ctx();
    let mut rng = StdRng::seed_from_u64(9);
    let real = 100usize;
    let logical = 128usize;
    let alpha = rand_ef(&mut rng);
    let input: Vec<Frac<EF>> = (0..real).map(|_| Frac { p: rand_ef(&mut rng), q: rand_ef(&mut rng) }).collect();
    let d = input.to_device_on(&ctx).unwrap();
    let out = zk_gkr_leaves(&d, real, logical, alpha, &ctx).unwrap();
    let host = openvm_cuda_common::copy::MemCopyD2H::to_host_on(&out, &ctx).unwrap();
    for i in 0..logical {
        let (p, q) = if i < real { (input[i].p, input[i].q + alpha) } else { (EF::ZERO, alpha) };
        assert_eq!((host[i].p, host[i].q), (p, q), "{i}");
    }
    let _ = DeviceBuffer::<EF>::new();
}

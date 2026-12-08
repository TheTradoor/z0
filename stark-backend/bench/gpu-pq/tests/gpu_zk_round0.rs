//! z0 GPU zk (M3.5): the blinded batch-constraint round 0 on the GPU against the CPU reference
//! driver (`LogupZerocheckCpu`), for the same `xi`, `lambda`, LogUp challenges and blinder
//! coefficients (from `ZkProver::trace_blinding` with `test_hooks::set_fixed_blinders`):
//!
//! * the `3 T` round-0 polynomials (`s'_0` LogUp numerator / denominator and zerocheck per trace,
//!   blinded degree `d (2^l - 1 + D_EF)`) are equal as polynomials (the GPU interpolates on its
//!   own cosets, so only trailing zero coefficients may differ);
//! * after the round-0 fold at `r_0` every folded column (plain and rotated, every part) equals
//!   the CPU's, i.e. includes the shift `Z_D(r_0) B(r_0)`.
#![cfg(feature = "zk")]

use itertools::Itertools;
use openvm_cuda_backend::prelude::{D_EF, EF, F, SC};
use openvm_stark_backend::{
    calculate_n_logup,
    p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32},
    p3_util::log2_strict_usize,
    prover::{stacked_pcs::StackedLayout, DeviceDataTransporter, LogupZerocheckCpu, MatrixDimensions},
    test_utils::{
        default_test_params_small, FibFixture, InteractionsFixture11, MixtureFixture,
        PreprocessedFibFixture, TestFixture,
    },
    zk::protocol::{test_hooks, ZkLayout, ZkProver, ZkTraceShape},
    StarkEngine, SystemParams,
};
use rand::{rngs::StdRng, Rng, SeedableRng};

type GpuEngine = openvm_cuda_backend::Pq128GpuEngine;
type RefEngine =
    openvm_stark_sdk::config::pq::PqRefEngine<openvm_stark_sdk::config::pq::Pq128InnerConfig>;

fn rand_ef(rng: &mut StdRng) -> EF {
    EF::from_basis_coefficients_fn(|_| F::from_u32(rng.random_range(0..F::ORDER_U32)))
}

fn trimmed(c: &[EF]) -> Vec<EF> {
    let mut v = c.to_vec();
    while v.last() == Some(&EF::ZERO) {
        v.pop();
    }
    v
}

fn check<Fx: TestFixture<SC>>(name: &str, fx: &Fx, params: SystemParams, seed: u64) {
    let gpu = GpuEngine::new(params.clone());
    let cpu = RefEngine::new(params.clone());
    let (pk, _vk) = fx.keygen(&gpu);
    let ctx = fx.generate_proving_ctx().into_sorted();
    let cpu_pk = cpu.device().transport_pk_to_device(&pk);
    let gpu_pk: openvm_stark_backend::prover::DeviceMultiStarkProvingKey<<GpuEngine as StarkEngine>::PB> =
        gpu.device().transport_pk_to_device(&pk);
    let gpu_ctx: openvm_stark_backend::prover::ProvingContext<<GpuEngine as StarkEngine>::PB> =
        gpu.device().transport_proving_ctx_to_device(&ctx);
    let l_skip = params.l_skip;

    // the LogUp interactions layout and n_logup, as both drivers compute them
    let meta = ctx
        .per_trace
        .iter()
        .map(|(a, t)| {
            let n = cpu_pk.per_air[*a].vk.symbolic_constraints.interactions.len();
            (n, log2_strict_usize(t.common_main.height()).max(l_skip))
        })
        .collect_vec();
    let total: u64 = meta.iter().map(|&(n, lh)| (n as u64) << lh).sum();
    let n_logup = calculate_n_logup(l_skip, total);
    let layout = StackedLayout::new(0, l_skip + n_logup, meta).unwrap();
    let n_max = log2_strict_usize(ctx.per_trace[0].1.common_main.height()).saturating_sub(l_skip);
    let n_global = n_max.max(n_logup);

    let mut rng = StdRng::seed_from_u64(seed);
    let xi = (0..l_skip + n_global).map(|_| rand_ef(&mut rng)).collect_vec();
    let (alpha, beta, lambda, r0) = (
        rand_ef(&mut rng),
        rand_ef(&mut rng),
        rand_ef(&mut rng),
        rand_ef(&mut rng),
    );

    // blinder coefficients of the real ZK layer (fixed blinders)
    test_hooks::set_fixed_blinders(Some(seed));
    let shapes = ctx
        .per_trace
        .iter()
        .map(|(a, t)| {
            ZkTraceShape::from_vk(&cpu_pk.per_air[*a].vk, log2_strict_usize(t.common_main.height()))
        })
        .collect_vec();
    let zl = ZkLayout::new(&params, cpu_pk.max_constraint_degree, D_EF, shapes);
    let zk = ZkProver::<SC>::new(zl);
    test_hooks::set_fixed_blinders(None);
    let blind = (0..ctx.per_trace.len()).map(|t| zk.trace_blinding(t)).collect_vec();
    assert!(blind.iter().flatten().flatten().all(|c| c.len() == D_EF));
    assert!(
        blind.iter().flatten().flatten().flatten().any(|&c| c != F::ZERO),
        "{name}: blinders are zero"
    );

    let mut cpu_p =
        LogupZerocheckCpu::<SC>::new(&cpu_pk, &ctx, n_logup, layout.clone(), alpha, beta).unwrap();
    cpu_p.xi = xi.clone();
    cpu_p.zk_blind = blind.clone();
    let cpu_polys = cpu_p.sumcheck_uni_round0_polys(&ctx, lambda).unwrap();
    cpu_p.fold_ple_evals(&ctx, r0);

    let (gpu_polys, gpu_mats) = openvm_cuda_backend::logup_zerocheck::zk_round0_for_test(
        &gpu_pk,
        &gpu_ctx,
        n_logup,
        layout,
        alpha,
        beta,
        xi,
        lambda,
        blind,
        r0,
        &gpu.device().device_ctx,
    )
    .unwrap();

    assert_eq!(cpu_polys.len(), gpu_polys.len(), "{name}");
    let t = ctx.per_trace.len();
    for (i, (c, g)) in cpu_polys.iter().zip(&gpu_polys).enumerate() {
        let kind = match i {
            i if i < 2 * t && i % 2 == 0 => "logup numer",
            i if i < 2 * t => "logup denom",
            _ => "zerocheck",
        };
        assert_eq!(trimmed(c.coeffs()), trimmed(g.coeffs()), "{name}: round-0 poly {i} ({kind})");
    }
    // the blinded degree is reached (the blinding is really applied): some round-0 polynomial
    // is longer than the unblinded bound d_T (2^l - 1) + 1 of its AIR
    let blinded = ctx.per_trace.iter().enumerate().any(|(ti, (a, _))| {
        let d = cpu_pk.per_air[*a].vk.max_constraint_degree as usize;
        let bound = openvm_stark_backend::prover::sumcheck::sumcheck_round0_deg(l_skip, d) + 1;
        d > 0
            && [2 * ti, 2 * ti + 1, 2 * t + ti]
                .iter()
                .any(|&i| trimmed(cpu_polys[i].coeffs()).len() > bound)
    });
    assert!(blinded, "{name}: round-0 polynomials not blinded");

    // folded columns: CPU per view matrix, GPU per part with plain then rotated columns
    for (ti, (air_idx, _)) in ctx.per_trace.iter().enumerate() {
        let need_rot = cpu_pk.per_air[*air_idx].vk.params.need_rot;
        let per = 1 + usize::from(need_rot);
        let cpu_views = &cpu_p.mat_evals_per_trace[ti];
        assert_eq!(cpu_views.len(), gpu_mats[ti].len() * per, "{name}: trace {ti} views");
        for (v, cm) in cpu_views.iter().enumerate() {
            let gm = &gpu_mats[ti][v / per];
            let w = cm.width();
            let h = cm.height();
            assert_eq!(gm.height(), h, "{name}: trace {ti} view {v} height");
            let off = (v % per) * w * h;
            assert_eq!(
                cm.values[..w * h],
                gm.values[off..off + w * h],
                "{name}: trace {ti} view {v} folded columns"
            );
        }
    }
}

#[test]
fn gpu_blinded_round0_matches_cpu_small_params() {
    let p = default_test_params_small();
    check("fib", &FibFixture::new(0, 1, 1 << 10), p.clone(), 1);
    check("interactions11", &InteractionsFixture11, p.clone(), 2);
    check("preprocessed_fib", &PreprocessedFibFixture::new(7, 3, vec![true; 64]), p.clone(), 3);
    let mixture: MixtureFixture<SC> = MixtureFixture::standard(8, SC::default_from_params(p.clone()));
    check("mixture", &mixture, p, 4);
}

#[test]
fn gpu_blinded_round0_matches_cpu_app_params() {
    let p = openvm_stark_sdk::config::pq::pq_app_params(12).unwrap();
    check("fib_app", &FibFixture::new(0, 1, 1 << 12), p.clone(), 5);
    let mixture: MixtureFixture<SC> = MixtureFixture::standard(10, SC::default_from_params(p.clone()));
    check("mixture_app", &mixture, p, 6);
}

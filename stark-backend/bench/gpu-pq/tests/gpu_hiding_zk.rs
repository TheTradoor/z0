//! z0 GPU PQ: hiding Merkle (M1) and the zero-knowledge layer (M3.4-M3.6: ZK-GKR, blinded round
//! 0, ZK stacked layout with reserved rows and ZK columns) on the GPU, against the CPU.
//! Built with `--features hiding` (PQ + salted commitments) or `--features zk` (PQ + ZK).
//!
//! * Salted Merkle trees: for the salts of a CPU `MerkleTree::new_hiding` tree (read back with
//!   `query_salt`), the GPU salted tree has the same root (base-field trace matrices and
//!   BabyBear^10 codeword matrices, several rows per query).
//! * Whole proofs: GPU proofs (hiding / zk) are accepted by the CPU verifier; tampered GPU zk
//!   proofs (ZK-GKR round, mask sums, s_0, a blinded column opening, trace and ZK-column stacking
//!   openings, the common-main commitment) are rejected.
//!
//! Not checked yet: byte identity of whole hiding / zk proofs. The salts come from
//! `hiding::sample_salts` (OS CSPRNG, no seed hook), so CPU and GPU commitments, and therefore
//! every later transcript value, differ between any two proofs. The mask RNG is seeded
//! (`zk::protocol::test_hooks::set_mask_seed`) on both sides; once a salt seed hook exists the
//! zk test below can assert byte identity directly (the GPU calls `sample_salts` with the same
//! arguments in the same order as the CPU).
#![cfg(feature = "hiding")]

use std::sync::Arc;

use openvm_cuda_backend::{
    base::DeviceMatrix,
    hash_scheme::Poseidon2MerkleHash,
    merkle_tree::MerkleTreeGpu,
    prelude::{Digest, D_EF, EF, F, SC},
};
use openvm_cuda_common::{
    common::get_device,
    copy::MemCopyH2D,
    stream::{CudaStream, GpuDeviceCtx, StreamGuard},
};
use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32},
    prover::{stacked_pcs::MerkleTree, ColMajorMatrix},
    test_utils::{
        default_test_params_small, FibFixture, InteractionsFixture11, MixtureFixture,
        PreprocessedFibFixture, TestFixture,
    },
    StarkEngine, StarkProtocolConfig,
};
use rand::{rngs::StdRng, Rng, SeedableRng};

type GpuEngine = openvm_cuda_backend::Pq128GpuEngine;
type CpuEngine =
    openvm_stark_sdk::config::pq::PqCpuEngine<openvm_stark_sdk::config::pq::Pq128InnerConfig>;

fn ctx() -> GpuDeviceCtx {
    GpuDeviceCtx {
        device_id: get_device().unwrap() as u32,
        stream: StreamGuard::new(CudaStream::new_non_blocking().unwrap()),
    }
}

fn rand_f(rng: &mut StdRng) -> F {
    F::from_u32(rng.random_range(0..F::ORDER_U32))
}

#[test]
fn salted_merkle_roots_match_cpu() {
    let ctx = ctx();
    let config = SC::default_from_params(default_test_params_small());
    let hasher = config.hasher();
    let salt_elems = <SC as StarkProtocolConfig>::MERKLE_SALT_ELEMS;
    assert!(salt_elems > 0);
    let mut rng = StdRng::seed_from_u64(21);
    for &(width, log_h) in &[(1usize, 3usize), (2, 6), (5, 8), (13, 10)] {
        let h = 1 << log_h;
        for log_rpq in [0usize, 1, 4] {
            if log_rpq > log_h {
                continue;
            }
            let rpq = 1 << log_rpq;
            let query_stride = h / rpq;

            // base-field trace matrix, base-field salts
            let vals: Vec<F> = (0..width * h).map(|_| rand_f(&mut rng)).collect();
            let cpu = MerkleTree::new_hiding(hasher, ColMajorMatrix::new(vals.clone(), width), rpq, salt_elems)
                .unwrap();
            let salts: Vec<F> = (0..query_stride)
                .flat_map(|g| cpu.query_salt(g).unwrap())
                .collect();
            let sw = salts.len() / query_stride;
            assert!(sw >= salt_elems);
            let d = DeviceMatrix::new(Arc::new(vals.to_device_on(&ctx).unwrap()), h, width);
            let gpu = MerkleTreeGpu::<F, Digest>::new_with_salts::<Poseidon2MerkleHash>(
                d, rpq, false, salts.clone(), sw, &ctx,
            )
            .unwrap();
            assert_eq!(gpu.root(), cpu.root().unwrap(), "base w={width} h={h} rpq={rpq}");
            assert_eq!(gpu.query_salt(query_stride - 1), cpu.query_salt(query_stride - 1).unwrap());
            // a different salt changes the root (the salt is really hashed)
            let mut salts2 = salts.clone();
            salts2[0] += F::ONE;
            let d = DeviceMatrix::new(Arc::new(vals.to_device_on(&ctx).unwrap()), h, width);
            let gpu2 = MerkleTreeGpu::<F, Digest>::new_with_salts::<Poseidon2MerkleHash>(
                d, rpq, false, salts2, sw, &ctx,
            )
            .unwrap();
            assert_ne!(gpu2.root(), cpu.root().unwrap());

            // BabyBear^10 codeword matrix (the GPU commits it as D_EF base columns), EF salts
            let ev: Vec<EF> = (0..width * h)
                .map(|_| EF::from_basis_coefficients_fn(|_| rand_f(&mut rng)))
                .collect();
            let cpu = MerkleTree::new_hiding(hasher, ColMajorMatrix::new(ev.clone(), width), rpq, salt_elems)
                .unwrap();
            let salts: Vec<F> = (0..query_stride)
                .flat_map(|g| {
                    cpu.query_salt(g)
                        .unwrap()
                        .into_iter()
                        .flat_map(|s: EF| s.as_basis_coefficients_slice().to_vec())
                })
                .collect();
            let sw = salts.len() / query_stride;
            // base column (c * D_EF + i) = coefficient i of EF column c
            let mut base = vec![F::ZERO; width * D_EF * h];
            for c in 0..width {
                for r in 0..h {
                    let co = ev[c * h + r].as_basis_coefficients_slice();
                    for i in 0..D_EF {
                        base[(c * D_EF + i) * h + r] = co[i];
                    }
                }
            }
            let d = DeviceMatrix::new(Arc::new(base.to_device_on(&ctx).unwrap()), h, width * D_EF);
            let gpu = MerkleTreeGpu::<F, Digest>::new_with_salts::<Poseidon2MerkleHash>(
                d, rpq, false, salts, sw, &ctx,
            )
            .unwrap();
            assert_eq!(gpu.root(), cpu.root().unwrap(), "ext w={width} h={h} rpq={rpq}");
        }
    }
}

fn gpu_proof_verifies<Fx: TestFixture<SC>>(name: &str, fx: &Fx, params: openvm_stark_backend::SystemParams) {
    let gpu = GpuEngine::new(params.clone());
    let cpu = CpuEngine::new(params);
    let (pk, vk) = fx.keygen(&gpu);
    #[cfg(feature = "zk")]
    openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed(Some(7));
    let gpu_proof = fx.prove(&gpu, &pk);
    // verified by the CPU engine's verifier (the same CPU verification code)
    cpu.verify(&vk, &gpu_proof)
        .unwrap_or_else(|e| panic!("{name}: GPU proof rejected by the CPU verifier: {e:?}"));
    let cpu_proof = fx.prove(&cpu, &pk);
    cpu.verify(&vk, &cpu_proof).unwrap();
    #[cfg(feature = "zk")]
    {
        openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed(None);
        // the ZK section is present, the plain GKR fields are empty
        assert!(gpu_proof.gkr_proof.claims_per_layer.is_empty());
        assert_eq!(gpu_proof.gkr_proof.q0_claim, EF::ZERO);
        assert_eq!(gpu_proof.zk.gkr_steps.len(), cpu_proof.zk.gkr_steps.len(), "{name}");
        // tampering: a ZK-GKR round message, a mask sum, a batch univariate coefficient
        if let Some(step) = gpu_proof.zk.gkr_steps.first() {
            if !step.round_polys.is_empty() && !step.round_polys[0].is_empty() {
                let mut bad = gpu_proof.clone();
                bad.zk.gkr_steps[0].round_polys[0][0] += EF::ONE;
                assert!(cpu.verify(&vk, &bad).is_err(), "{name}: tampered GKR round accepted");
            }
        }
        let mut bad = gpu_proof.clone();
        bad.zk.batch_mask_sum += EF::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "{name}: tampered batch mask sum accepted");
        let mut bad = gpu_proof.clone();
        bad.batch_constraint_proof.univariate_round_coeffs[0] += EF::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "{name}: tampered s_0 accepted");
        // M3.5 / M3.6: the blinded s_0 has the ZK degree; a blinded column opening, a ZK-column
        // stacking opening (the last stacked column of the common main: R_2), a reserved-row
        // carrying trace stacking opening, the stacked mask sum and the common-main commitment
        assert_eq!(
            gpu_proof.batch_constraint_proof.univariate_round_coeffs.len(),
            cpu_proof.batch_constraint_proof.univariate_round_coeffs.len(),
            "{name}: blinded s_0 length"
        );
        assert_eq!(
            gpu_proof.stacking_proof.stacking_openings[0].len(),
            cpu_proof.stacking_proof.stacking_openings[0].len(),
            "{name}: common-main stacked width (trace + ZK columns)"
        );
        let mut bad = gpu_proof.clone();
        bad.batch_constraint_proof.column_openings[0][0][0] += EF::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "{name}: tampered column opening accepted");
        let mut bad = gpu_proof.clone();
        let last = bad.stacking_proof.stacking_openings[0].len() - 1;
        bad.stacking_proof.stacking_openings[0][last] += EF::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "{name}: tampered ZK-column stacking opening accepted");
        let mut bad = gpu_proof.clone();
        bad.stacking_proof.stacking_openings[0][0] += EF::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "{name}: tampered trace stacking opening accepted");
        let mut bad = gpu_proof.clone();
        bad.zk.stack_mask_sum += EF::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "{name}: tampered stacked mask sum accepted");
        let mut bad = gpu_proof.clone();
        bad.common_main_commit = cpu_proof.common_main_commit;
        assert!(cpu.verify(&vk, &bad).is_err(), "{name}: swapped common-main commitment accepted");
    }
    // salts are revealed with the openings
    assert!(!gpu_proof.whir_proof.initial_round_salts[0].is_empty());
    assert!(!gpu_proof.whir_proof.initial_round_salts[0][0].is_empty());
    let g = openvm_stark_backend::codec::Encode::encode_to_vec(&gpu_proof).unwrap();
    let c = openvm_stark_backend::codec::Encode::encode_to_vec(&cpu_proof).unwrap();
    assert_eq!(g.len(), c.len(), "{name}: GPU and CPU proof sizes differ");
}

#[test]
fn gpu_hiding_or_zk_proofs_verify_small_params() {
    let p = default_test_params_small();
    gpu_proof_verifies("fib", &FibFixture::new(0, 1, 1 << 10), p.clone());
    gpu_proof_verifies("interactions11", &InteractionsFixture11, p.clone());
    gpu_proof_verifies("preprocessed_fib", &PreprocessedFibFixture::new(7, 3, vec![true; 64]), p.clone());
    let mixture: MixtureFixture<SC> = MixtureFixture::standard(8, SC::default_from_params(p.clone()));
    gpu_proof_verifies("mixture", &mixture, p);
}

#[test]
fn gpu_hiding_or_zk_proofs_verify_app_params() {
    let p = openvm_stark_sdk::config::pq::pq_app_params(12).unwrap();
    // zk (M3.5): the last 2^l_skip rows of every common-main stacked column are reserved, so a
    // trace of the full stacked height (2^12) does not fit; the CPU prover refuses it as well.
    let fib_log_h = if cfg!(feature = "zk") { 11 } else { 12 };
    gpu_proof_verifies("fib_app", &FibFixture::new(0, 1, 1 << fib_log_h), p.clone());
    let mixture: MixtureFixture<SC> = MixtureFixture::standard(10, SC::default_from_params(p.clone()));
    gpu_proof_verifies("mixture_app", &mixture, p);
}

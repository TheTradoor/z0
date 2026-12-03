//! Fixed public unused physical-tail fixtures, not privacy or ZK evidence.
//! Seven explicit native commits, two independent sequential source/mask proof cases.
//! Ordinary-only selected profile; no proof/data/transcript clone or producer replay.
#![cfg(all(feature = "pq128", not(feature = "zk")))]
// z0 fork, feature `zk` (M3.4): these experimental components drive the plain native
// protocol through the coordinator / verifier, which only produce and accept ZK proofs under
// `zk`; they stay covered by the non-ZK suites.

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, PrimeCharacteristicRing},
    prover::{
        mask_pcs::prove_mask_pcs_opening,
        masked_source::prove_masked_source_with_mask_requests,
        precommit_padding::{
            stacked_commit_with_unclaimed_tail, UnclaimedTailError, UnclaimedTailLimits,
        },
        stacked_pcs::{stacked_commit, StackedLayout, StackedPcsData},
        ColMajorMatrix, DeviceDataTransporter, MatrixDimensions,
    },
    test_utils::{InteractionsFixture11, TestFixture},
    verifier::{
        mask_pcs::verify_mask_pcs_opening,
        masked_source::{verify_masked_source, ExpectedSourceAir},
    },
    FiatShamirTranscript, StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{
    pq_app_params, Ef10, P24DuplexSponge, Pq128InnerConfig, PqRefEngine, F,
};

type SC = Pq128InnerConfig;
type Engine = PqRefEngine<SC>;
const LEAVES: usize = 64;
const ACTIVE: usize = 640;
const TAIL: usize = 3456;

fn limits() -> UnclaimedTailLimits {
    UnclaimedTailLimits { max_stacked_cells: 4096, max_rs_cells: 16384 }
}

fn layout_metadata(layout: &StackedLayout) -> Vec<(usize, usize, usize, usize, usize)> {
    layout.sorted_cols.iter().map(|(m, c, s)|
        (*m, *c, s.col_idx, s.row_idx, s.log_height())).collect()
}

#[test]
fn zero_tail_compatibility_full_span_preservation_and_refusals() {
    let engine = Engine::new(pq_app_params(12).unwrap());
    let config = engine.config();
    let params = config.params();
    let matrix = ColMajorMatrix::new((0..ACTIVE).map(|i| F::from_usize(i + 1)).collect(), 10);
    let mut zeros = vec![F::ZERO; TAIL];
    // Exactly two real commits: old native zero-fill and the explicit all-zero tail.
    let (old_root, old) = stacked_commit(config.hasher(), params.l_skip, params.n_stack,
        params.log_blowup, params.k_whir(), &[&matrix]).unwrap();
    let (new_root, new) = stacked_commit_with_unclaimed_tail(config, &[&matrix], &zeros, limits()).unwrap();
    assert_eq!(old_root, new_root);
    assert_eq!(layout_metadata(&old.layout), layout_metadata(&new.layout));
    assert_eq!(old.matrix.values, new.matrix.values);
    assert_eq!(old.tree.backing_matrix().values, new.tree.backing_matrix().values);
    assert_eq!(&new.matrix.values[..ACTIVE], matrix.values.as_slice());
    assert!(new.matrix.values[ACTIVE..].iter().all(|&v| v == F::ZERO));
    drop(old);
    drop(new);

    assert!(matches!(stacked_commit_with_unclaimed_tail(config, &[&matrix], &zeros[..TAIL - 1], limits()),
        Err(UnclaimedTailError::TailLength { expected: TAIL, actual }) if actual == TAIL - 1));
    zeros.push(F::ZERO);
    assert!(matches!(stacked_commit_with_unclaimed_tail(config, &[&matrix], &zeros, limits()),
        Err(UnclaimedTailError::TailLength { expected: TAIL, actual }) if actual == TAIL + 1));
    zeros.pop();
    assert!(matches!(stacked_commit_with_unclaimed_tail(config, &[&matrix], &zeros,
        UnclaimedTailLimits { max_stacked_cells: 4095, max_rs_cells: 16384 }),
        Err(UnclaimedTailError::CellLimit { .. })));
    assert!(matches!(stacked_commit_with_unclaimed_tail(config, &[&matrix], &zeros,
        UnclaimedTailLimits { max_stacked_cells: 4096, max_rs_cells: 16383 }),
        Err(UnclaimedTailError::CellLimit { .. })));
    let mut malformed = ColMajorMatrix::new(vec![F::ONE; 4], 1);
    malformed.values.pop();
    assert!(matches!(stacked_commit_with_unclaimed_tail(config, &[&malformed], &[], limits()),
        Err(UnclaimedTailError::InvalidTrace { .. })));
    let short = ColMajorMatrix::new([1, 2, 3, 4].map(F::from_u32).to_vec(), 1);
    let taller = ColMajorMatrix::new(vec![F::ONE; 8], 1);
    assert!(matches!(stacked_commit_with_unclaimed_tail(config, &[&short, &taller], &[], limits()),
        Err(UnclaimedTailError::InvalidTrace { .. })));

    // Third real commit: all 16 lifted slots are declared, including the 12 stride holes.
    let padding: Vec<_> = (0..4080).map(|i| F::from_usize(101 + i)).collect();
    let (_, sparse) = stacked_commit_with_unclaimed_tail(config, &[&short], &padding, limits()).unwrap();
    assert_eq!((sparse.matrix.height(), sparse.matrix.width()), (4096, 1));
    assert_eq!(sparse.layout.get(0, 0).unwrap().stride(4), 4);
    for i in 0..16 {
        let expected = if i % 4 == 0 { short.values[i / 4] } else { F::ZERO };
        assert_eq!(sparse.matrix.values[i], expected);
    }
    assert_eq!(&sparse.matrix.values[16..], padding.as_slice());
}

fn commit_mask(config: &SC, values: &[Ef10], case: usize, role: usize)
    -> (<SC as StarkProtocolConfig>::Digest, StackedPcsData<F, <SC as StarkProtocolConfig>::Digest>)
{
    assert_eq!(values.len(), LEAVES);
    assert_eq!(<Ef10 as BasedVectorSpace<F>>::DIMENSION, 10);
    let mut columns = Vec::with_capacity(ACTIVE);
    for j in 0..10 {
        for value in values { columns.push(value.as_basis_coefficients_slice()[j]); }
    }
    let matrix = ColMajorMatrix::new(columns, 10);
    // Public deterministic values, independently rebuilt per case and role; no entropy claim.
    let padding: Vec<_> = (0..TAIL).map(|i| F::from_usize(1001 + 10000 * case + 5000 * role + i)).collect();
    let (root, data) = stacked_commit_with_unclaimed_tail(config, &[&matrix], &padding, limits()).unwrap();
    assert_eq!(layout_metadata(&data.layout).len(), 10);
    assert_eq!(&data.matrix.values[..ACTIVE], matrix.values.as_slice());
    assert_eq!(&data.matrix.values[ACTIVE..], padding.as_slice());
    assert_eq!(data.tree.backing_matrix().height(), 16384);
    (root, data)
}

#[test]
fn native_source_and_masks_authenticate_precommit_tail_but_reject_postcommit_change() {
    let engine = Engine::new(pq_app_params(12).unwrap());
    assert_eq!((engine.params().l_skip, engine.params().n_stack, engine.params().log_blowup), (4, 8, 2));
    let fixture = InteractionsFixture11;
    let (pk, vk) = fixture.keygen(&engine);
    let device_pk = engine.device().transport_pk_to_device(&pk);
    let expected = [ExpectedSourceAir::present(0, 2, &[]), ExpectedSourceAir::present(1, 3, &[])];
    let scale = Ef10::from_basis_coefficients_fn(|j| F::from_usize(j + 1));
    let offset = Ef10::from_basis_coefficients_fn(|j| F::from_usize(j + 2));
    let r = vec![scale; LEAVES];
    let s: Vec<_> = (0..LEAVES).map(|i| if i & 1 == 0 { offset } else { -offset }).collect();
    // Two independent sequential programmes: four real padded pre-GKR commits total.
    // Each iteration drops its proof/PCS data before the next; no producer replay or clones.
    for case in 0..2 {
        let (root_r, mut data_r) = commit_mask(engine.config(), &r, case, 0);
        let (root_s, data_s) = commit_mask(engine.config(), &s, case, 1);
        let mut producer = engine.initial_transcript();
        let (source_proof, requests) = prove_masked_source_with_mask_requests(
            engine.device(), &mut producer, &device_pk, fixture.generate_proving_ctx(),
            &r, &s, [root_r, root_s], LEAVES,
        ).unwrap();
        assert_eq!(requests.point().len(), 6);
        if case == 1 {
            // The original tree and bound root remain intact; only a physical tail cell changes.
            data_r.matrix.values[ACTIVE] += F::ONE;
            assert_eq!(data_r.commit().unwrap(), root_r);
        }
        // A generic resource/allocation error must never count as attack rejection.
        // Native producer success is required, then the genuine consumer decides authenticity.
        let proof = prove_mask_pcs_opening(engine.device(), &mut producer, requests, [data_r, data_s]).unwrap();
        let mut verifier = engine.initial_transcript();
        let source = verify_masked_source(engine.config(), &vk, &expected, &source_proof, &mut verifier, LEAVES).unwrap();
        let result = verify_mask_pcs_opening(engine.config(), &mut verifier, &source, &proof);
        if case == 0 {
            let checked = result.unwrap();
            assert_eq!(checked.roots(), [root_r, root_s]);
            assert_eq!(checked.values()[0], scale);
            assert_eq!(<P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut producer),
                <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut verifier));
        } else {
            assert!(result.is_err());
        }
    }
}

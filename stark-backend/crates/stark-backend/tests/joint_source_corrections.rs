//! Isolated joint-producer arithmetic controls, not an accepting or hiding proof.
//! Public diagnostics only: no raw E/Cb/column/individual-mask opening accessor.
//! No legacy proof replay, transcript clone, challenge override or RNG.
#![cfg(all(feature = "pq128", feature = "test-utils", not(feature = "hiding-merkle")))]

use openvm_stark_backend::{
    any_air_arc_vec,
    p3_field::{BasedVectorSpace, PrimeCharacteristicRing},
    keygen::types::MultiStarkVerifyingKey,
    poly_common::eval_eq_mle,
    prover::{
        joint_masked_source::{prove_joint_masked_source, validate_joint_source_point, validate_joint_prism_point, JointSourceProverError, JointSourceMessages, PendingJointCorrectionRelation},
        joint_source_corrections::{prepare_joint_mask_inputs, evaluate_boolean_zero_sum_mask,
            evaluate_quartic_zero_sum_mask, evaluate_quartic_zero_sum_round,
            source_zero_sum_univariate_coefficients, validate_joint_backing_shape, JointCorrectionError, JointCorrectionLimits, JointPrimitiveRole},
        source_mask_adapter::{prepare_source_masks, SourceMaskLimits},
        AirProvingContext, ColMajorMatrix, DeviceDataTransporter, ProvingContext,
        masked_terminal::{interpolate_terminal_quartic, masked_terminal_expression},
    },
    test_utils::dummy_airs::interaction::{
        dummy_interaction_air::DummyInteractionAir,
        self_interaction_air::{SelfInteractionAir, SelfInteractionChip},
    },
    verifier::{fractional_sumcheck_gkr::verify_gkr, masked_source::ExpectedSourceAir},
    AirRef, FiatShamirTranscript, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Ef10 as E, Pq128InnerConfig as SC, PqRefEngine, F};

fn signed(value: i32) -> E {
    if value < 0 { -E::from_u32(value.unsigned_abs()) } else { E::from_u32(value as u32) }
}

// Independent coefficient evaluation; the saved literal vectors are not generated
// through the producer's mask constructor or round projection.
fn polynomial(coefficients: &[E], point: E) -> E {
    coefficients.iter().rev().fold(E::ZERO, |value, &coefficient| value * point + coefficient)
}

#[test]
fn independent_quartic_literals_and_singular_source_precheck() {
    let a = E::from_u32(2);
    let h_a = [1, 3, -6].map(signed);
    let h_b = [-3, 11, -6].map(signed);
    let fixed_z_b = [4, -8].map(signed);
    let sent = [-2, -17, -44, -83].map(signed);
    for index in 0..=4 {
        let t = E::from_usize(index);
        let equality = -E::ONE + E::from_u32(3) * t;
        let alternating = E::ONE - E::from_u32(2) * t;
        assert_eq!(masked_terminal_expression(equality, a,
            [E::ZERO, E::ONE, E::ONE, alternating]), polynomial(&h_a, t));
        assert_eq!(masked_terminal_expression(equality, a,
            [alternating, E::ONE, E::ONE, E::ZERO]), polynomial(&h_b, t));
        assert_eq!(polynomial(&h_a, t), polynomial(&h_b, t) + polynomial(&fixed_z_b, t));
        if index != 0 { assert_eq!(polynomial(&h_a, t), sent[index - 1]); }
    }
    assert_eq!(polynomial(&h_a, E::ZERO) + polynomial(&h_a, E::ONE), -E::ONE);

    let z0 = [1, -11, 2, 3, 4].map(signed);
    let z1 = [5, -31, 6, 7, 8].map(signed);
    assert_eq!(polynomial(&z0, E::ZERO) + polynomial(&z0, E::ONE), E::ZERO);
    assert_eq!(polynomial(&z1, E::ZERO) + polynomial(&z1, E::ONE), E::ZERO);
    let first = [-2, 150, 782, 2410].map(signed);
    let second = [70, 226, 878, 2548].map(signed);
    let free = [[E::ONE, E::from_u32(2), E::from_u32(3), E::from_u32(4)],
        [E::from_u32(5), E::from_u32(6), E::from_u32(7), E::from_u32(8)]];
    let prefix = polynomial(&z0, E::from_u32(2));
    assert_eq!(prefix, E::from_u32(75));
    for index in 0..4 {
        let point = E::from_usize(index + 1);
        assert_eq!(E::from_u32(2) * polynomial(&z0, point), first[index]);
        assert_eq!(prefix + polynomial(&z1, point), second[index]);
        assert_eq!(evaluate_boolean_zero_sum_mask(free[0], point), polynomial(&z0, point));
        assert_eq!(evaluate_quartic_zero_sum_round(&free, &[], point).unwrap(), first[index]);
        assert_eq!(evaluate_quartic_zero_sum_round(&free, &[E::from_u32(2)], point).unwrap(), second[index]);
    }
    assert_eq!(E::from_u32(80) + second[0], first[1]);
    assert_eq!(prefix + polynomial(&z1, E::from_u32(3)), E::from_u32(878));
    assert_eq!(evaluate_quartic_zero_sum_mask(&free, &[E::from_u32(2), E::from_u32(3)]).unwrap(), E::from_u32(878));
    let mut cube_sum = E::ZERO;
    for x in [E::ZERO, E::ONE] {
        for y in [E::ZERO, E::ONE] {
            cube_sum += evaluate_quartic_zero_sum_mask(&free, &[x, y]).unwrap();
        }
    }
    assert_eq!(cube_sum, E::ZERO);
    assert!(evaluate_quartic_zero_sum_mask(&free, &[E::ONE]).is_err());
    assert!(evaluate_quartic_zero_sum_round(&free, &[E::ONE; 2], E::ONE).is_err());
    assert!(matches!(evaluate_quartic_zero_sum_mask::<E>(&[], &[]),
        Err(JointCorrectionError::Shape { expected: 1, actual: 0, .. })));
    assert!(matches!(evaluate_quartic_zero_sum_round::<E>(&[], &[], E::ONE),
        Err(JointCorrectionError::Shape { expected: 1, actual: 0, .. })));
    let too_many = [[E::ONE; 4]; 10];
    assert!(matches!(evaluate_quartic_zero_sum_mask(&too_many, &[E::ONE; 10]),
        Err(JointCorrectionError::RoundLimit { actual: 10, maximum: 9 })));
    assert!(matches!(evaluate_quartic_zero_sum_round(&too_many, &[], E::ONE),
        Err(JointCorrectionError::RoundLimit { actual: 10, maximum: 9 })));

    // Source basis exercises all three D16-multiple pivots AND the exact degree60.
    let source_coefficients = source_zero_sum_univariate_coefficients(&source_uni_free()).unwrap();
    assert_eq!(source_coefficients.len(), 61);
    for (degree, &value) in source_coefficients.iter().enumerate() {
        let literal = match degree { 0 => signed(-6), 1 => E::from_u32(4),
            16 | 60 => E::ONE, 32 => E::from_u32(2), 48 => E::from_u32(3), _ => E::ZERO };
        assert_eq!(value, literal);
    }
    assert_eq!(source_coefficients.iter().step_by(16).copied().sum::<E>() * E::from_u32(16), E::ZERO);
    assert_eq!(polynomial(&source_coefficients, E::ONE), E::from_u32(5));
    assert_eq!(polynomial(&source_coefficients, E::from_u32(2)), E::from_u64(1153765938126979074));
    let source_second = [0, 156, 808, 2478].map(signed);
    for (index, &literal) in source_second.iter().enumerate() {
        assert_eq!(polynomial(&source_coefficients, E::ONE)
            + evaluate_boolean_zero_sum_mask(free[1], E::from_usize(index + 1)), literal);
    }
    assert_eq!(E::from_u32(10) + source_second[0], E::from_u32(2) * polynomial(&source_coefficients, E::ONE));
    assert!(source_zero_sum_univariate_coefficients(&[E::ZERO; 59]).is_err());
    assert!(source_zero_sum_univariate_coefficients(&[E::ZERO; 61]).is_err());

    // Saved exact source-owner scalar identity, not a forced native challenge.
    let u = E::from_u32(70860);
    let v = E::from_u32(486579);
    let r = E::from_u32(3);
    let s = E::from_u32(5);
    let z = -E::from_u32(3);
    let correction = z - r * (u + (s + a) * v);
    assert_eq!(correction, -E::from_u32(10430742));
    let raw = masked_terminal_expression(E::ONE, a, [E::from_u32(11), E::from_u32(13), r, s]);
    let blinded = masked_terminal_expression(E::ONE, a,
        [E::from_u32(11) + u, E::from_u32(13) + v, r, s]);
    assert_eq!(blinded + correction, raw + z);
    assert_ne!(blinded + correction + E::ONE, raw + z);
    // Zero random-point factors/challenges remain valid scalar relations. A zero
    // random-point R is distinct from the forbidden zero Boolean scale input.
    for (eq, scale, alpha) in [(E::ZERO, r, a), (E::ONE, E::ZERO, a), (E::ONE, r, E::ZERO)] {
        let c = z - eq * scale * (u + (s + alpha) * v);
        let h = masked_terminal_expression(eq, alpha, [E::from_u32(11), E::from_u32(13), scale, s]);
        let h_bar = masked_terminal_expression(eq, alpha,
            [E::from_u32(11) + u, E::from_u32(13) + v, scale, s]);
        assert_eq!(h_bar + c, h + z);
        assert_ne!(h_bar + c + E::ONE, h + z);
    }

    // ColMajorMatrix stores BOTH dimensions independently. Validate stored metadata
    // and exact backing before native access; sorting itself reads stored height.
    let exact = ColMajorMatrix::new(vec![F::ONE; 8], 2);
    assert!(validate_joint_backing_shape(&exact, 4, 2).is_ok());
    let mut short = ColMajorMatrix::new(vec![F::ONE; 8], 2);
    short.values.pop();
    assert!(matches!(validate_joint_backing_shape(&short, 4, 2),
        Err(JointCorrectionError::Shape { section: "matrix backing values", expected: 8, actual: 7 })));
    let mut suffix = ColMajorMatrix::new(vec![F::ONE; 8], 2);
    suffix.values.push(F::ONE);
    assert!(matches!(validate_joint_backing_shape(&suffix, 4, 2),
        Err(JointCorrectionError::Shape { section: "matrix backing values", expected: 8, actual: 9 })));
    assert!(matches!(validate_joint_backing_shape(&exact, 4, 0),
        Err(JointCorrectionError::ContextMismatch(_))));
    assert!(matches!(validate_joint_backing_shape(&exact, 4, 1),
        Err(JointCorrectionError::Shape { section: "matrix stored width", expected: 1, actual: 2 })));
    let mut wrong_height = ColMajorMatrix::new(vec![F::ONE; 8], 2);
    wrong_height.values.extend([F::ONE; 8]);
    assert!(matches!(validate_joint_backing_shape(&wrong_height, 8, 2),
        Err(JointCorrectionError::Shape { section: "matrix stored height", expected: 8, actual: 4 })));
    let overflowing_height = 1usize << (usize::BITS - 1);
    assert!(matches!(validate_joint_backing_shape(&exact, overflowing_height, 2),
        Err(JointCorrectionError::DimensionOverflow)));

    // Data-only precheck: never override or resample an actual proof challenge.
    let mut eta = [E::from_u32(2); 9];
    assert!(validate_joint_source_point(&eta).is_ok());
    eta[4] = E::ZERO;
    assert!(validate_joint_source_point(&eta).is_ok());
    eta[4] = E::ONE;
    assert!(matches!(validate_joint_source_point(&eta),
        Err(JointSourceProverError::SingularSourcePoint)));
    assert!(matches!(validate_joint_source_point(&eta[..8]),
        Err(JointSourceProverError::InvalidContext(_))));
    assert!(validate_joint_prism_point(E::ZERO).is_ok());
    assert!(matches!(validate_joint_prism_point(E::ONE),
        Err(JointSourceProverError::NativePrismNode)));
    assert!(matches!(validate_joint_prism_point(-E::ONE),
        Err(JointSourceProverError::NativePrismNode)));
    assert!(validate_joint_prism_point(gamma()).is_ok());
}

type Engine = PqRefEngine<SC>;

fn mixed_airs() -> Vec<AirRef<SC>> {
    any_air_arc_vec!(DummyInteractionAir::new(1, true, 0), SelfInteractionAir { width: 1, bus_index: 1 })
}

fn expected_airs() -> [ExpectedSourceAir<'static, F>; 2] {
    [ExpectedSourceAir::present(0, 2, &[]), ExpectedSourceAir::present(1, 5, &[])]
}

fn source_limits() -> SourceMaskLimits {
    SourceMaskLimits { max_airs: 2, max_interactions: 9,
        max_raw_cells_per_family: 260, max_lifted_leaves: 512 }
}

fn joint_limits() -> JointCorrectionLimits {
    JointCorrectionLimits { max_airs: 2, max_interactions: 9, max_public_values: 0,
        max_total_input_cells: 16720, max_stacked_cells_per_commit: 8192,
        max_rs_cells_per_commit: 32768, max_total_stacked_cells: 32768,
        max_total_rs_cells: 131072 }
}

fn raw_masks() -> [Vec<E>; 2] {
    let mut u = Vec::with_capacity(260);
    let mut v = Vec::with_capacity(260);
    for interaction in 0..8 {
        u.extend((0..32).map(|_| E::from_usize(interaction + 1)));
        v.extend((0..32).map(|_| E::from_usize(interaction + 10)));
    }
    u.extend([E::from_u32(17); 4]);
    v.extend([E::from_u32(29); 4]);
    [u, v]
}

fn gamma() -> E {
    E::from_basis_coefficients_fn(|j| if j == 1 { F::ONE } else { F::ZERO })
}

fn quartic_free(index: usize) -> [E; 4] {
    [E::from_usize(index + 1) + gamma(), E::from_usize(index + 2),
        E::from_usize(index + 3), E::from_usize(index + 4)]
}

fn quartic_value(free: [E; 4], point: E) -> E {
    let [a, b, c, d] = free;
    let square = point * point;
    a * (E::ONE - E::from_u32(2) * point) + b * (square - point)
        + c * (square * point - point) + d * (square * square - point)
}

fn source_uni_free() -> Vec<E> {
    let mut free = vec![E::ZERO; 60];
    free[0] = E::from_u32(4);
    free[15] = E::ONE;
    free[31] = E::from_u32(2);
    free[47] = E::from_u32(3);
    free[59] = E::ONE; // Exercise the admitted degree60, not just low coefficients.
    free
}

#[test]
fn actual_joint_producer_public_recurrences_and_same_mask_correction() {
    let engine = Engine::new(pq_app_params(12).unwrap());
    let (pk, vk) = engine.keygen(&mixed_airs());
    let expected = expected_airs();
    // Typed precommit refusals: none is allowed to count a resource failure as success.
    for case in 0..10 {
        let bad_owner = prepare_source_masks(engine.config(), &vk, &expected, raw_masks(), source_limits()).unwrap();
        let mut bad_r = vec![E::ONE; 512];
        let mut bad_s = vec![E::ZERO; 512];
        let mut bad_q: Vec<_> = (0..9).map(quartic_free).collect();
        let mut bad_uni = source_uni_free();
        let mut bad_bool = vec![[E::ONE; 4]];
        let mut caps = joint_limits();
        let wrong_pv = [F::ONE];
        let wrong_expected = [ExpectedSourceAir::present(0, 2, &wrong_pv), expected[1]];
        let statement = if case == 9 { &wrong_expected[..] } else { &expected[..] };
        match case {
            0 => { bad_r.pop(); }
            1 => bad_r[0] = E::ZERO,
            2 => bad_s[0] = E::ONE,
            3 => { bad_q.pop(); }
            4 => { bad_uni.pop(); }
            5 => { bad_bool.pop(); }
            6 => caps.max_stacked_cells_per_commit = 8191,
            7 => caps.max_total_rs_cells = 131071,
            8 => caps.max_total_input_cells = 16719,
            9 => {},
            _ => unreachable!(),
        }
        let result = prepare_joint_mask_inputs(engine.device(), &vk, statement, bad_owner,
            bad_r, bad_s, bad_q, bad_uni, bad_bool, caps);
        match case {
            0 => assert!(matches!(result, Err(JointCorrectionError::Shape { section: "R", expected: 512, actual: 511 }))),
            1 => assert!(matches!(result, Err(JointCorrectionError::ZeroScale { index: 0 }))),
            2 => assert!(matches!(result, Err(JointCorrectionError::NonZeroOffsetSum))),
            3 => assert!(matches!(result, Err(JointCorrectionError::Shape { expected: 9, actual: 8, .. }))),
            4 => assert!(matches!(result, Err(JointCorrectionError::Shape { expected: 60, actual: 59, .. }))),
            5 => assert!(matches!(result, Err(JointCorrectionError::Shape { expected: 1, actual: 0, .. }))),
            6 => assert!(matches!(result, Err(JointCorrectionError::LocalLimit {
                section: "stacked cells per primitive", actual: 8192, maximum: 8191 }))),
            7 => assert!(matches!(result, Err(JointCorrectionError::LocalLimit {
                section: "total primitive RS cells", actual: 131072, maximum: 131071 }))),
            8 => assert!(matches!(result, Err(JointCorrectionError::LocalLimit {
                section: "total primitive input cells", actual: 16720, maximum: 16719 }))),
            9 => assert!(matches!(result, Err(JointCorrectionError::ContextMismatch("expected trace/arity/interactions")))),
            _ => unreachable!(),
        }
    }
    let owner = prepare_source_masks(engine.config(), &vk, &expected, raw_masks(), source_limits()).unwrap();
    let scale = E::ONE + gamma();
    let offset = E::from_u32(2) + gamma();
    let r = vec![scale; 512];
    let s = (0..512).map(|i| if i & 1 == 0 { offset } else { -offset }).collect();
    let inputs = prepare_joint_mask_inputs(engine.device(), &vk, &expected, owner, r, s,
        (0..9).map(quartic_free).collect(), source_uni_free(),
        vec![[E::from_u32(5), E::from_u32(6), E::from_u32(7), E::from_u32(8)]],
        joint_limits()).unwrap();
    assert_eq!(inputs.primitive_count(), 6);
    let roles = [JointPrimitiveRole::Scale, JointPrimitiveRole::Offset,
        JointPrimitiveRole::Numerator, JointPrimitiveRole::Denominator,
        JointPrimitiveRole::QuarticFree, JointPrimitiveRole::SourceFree];
    for (index, shape) in inputs.primitive_shapes().iter().enumerate() {
        assert_eq!(shape.role, roles[index]);
        assert_eq!(shape.stacked_height, 4096);
        assert_eq!(shape.stacked_width, if index < 2 { 2 } else { 1 });
        assert_eq!(shape.rs_height, 16384);
        assert_eq!(shape.input_cells, [5120, 5120, 2600, 2600, 640, 640][index]);
    }
    assert_eq!(inputs.params(), engine.params());
    assert_eq!(inputs.key_pre_hash(), vk.pre_hash);
    assert_eq!(inputs.trace_air_ids(), &[1, 0]);
    assert_eq!(inputs.n_per_trace(), &[1, -2]);
    let roots = inputs.roots();

    let dummy = ColMajorMatrix::new([0, 0, 0, 0, 1, 2, 3, 4].map(F::from_u32).to_vec(), 2);
    let ctx = ProvingContext::new(vec![
        (0, AirProvingContext::simple_no_pis(dummy)),
        (1, SelfInteractionChip { width: 1, log_height: 5 }.generate_proving_ctx::<SC>()),
    ]);
    let device_pk = engine.device().transport_pk_to_device(&pk);
    let mut producer = engine.initial_transcript();
    // ONE genuine new joint production. No healthy ordinary proof or producer replay.
    let output = prove_joint_masked_source(engine.device(), &mut producer, &device_pk, ctx, inputs).unwrap();
    let messages = &output.messages;
    let pending = &output.pending;
    assert_eq!(messages.primitive_roots, roots);
    assert_eq!(pending.primitive_roots(), roots);
    assert_eq!(pending.context().mask_roots(), [roots[0], roots[1]]);
    assert_eq!(pending.context().leaf_count(), 512);
    assert_eq!(pending.context().rounds(), 9);
    assert_eq!(messages.public_values, vec![vec![], vec![]]);
    assert_eq!(messages.trace_vdata.len(), 2);
    assert_eq!(messages.trace_vdata[0].as_ref().unwrap().log_height, 2);
    assert_eq!(messages.trace_vdata[1].as_ref().unwrap().log_height, 5);
    assert_eq!(messages.terminal.gkr.claims_per_layer.len(), 9);
    assert_eq!(messages.terminal.gkr.logup_pow_witness, F::ZERO);
    assert_eq!(messages.terminal.round_evals.len(), 9);
    assert_eq!(pending.xi().len(), 9);
    assert_eq!(pending.eta().len(), 9);
    assert_eq!(pending.batch_point().len(), 2);
    assert_ne!(pending.eta()[4], E::ONE);

    // Public GKR endpoint and actual nine quartic recurrences, independently evaluated.
    let last = messages.terminal.gkr.claims_per_layer.last().unwrap();
    let mu_last = pending.xi()[0];
    let pstar = last.p_xi_0 + mu_last * (last.p_xi_1 - last.p_xi_0);
    let qstar = last.q_xi_0 + mu_last * (last.q_xi_1 - last.q_xi_0);
    let mut claim = pstar + pending.alpha() * qstar;
    for (values, &point) in messages.terminal.round_evals.iter().zip(pending.eta()) {
        claim = interpolate_terminal_quartic(
            &[claim - values[0], values[0], values[1], values[2], values[3]], point).unwrap();
    }
    assert_eq!(claim, pending.quartic_claim());
    let [p_bar, q_bar, r_at, s_at, c_q] = messages.terminal.terminal_values;
    assert_eq!(r_at, scale);
    assert_eq!(s_at, offset * (E::ONE - E::from_u32(2) * pending.eta()[0]));
    let equality = eval_eq_mle(pending.xi(), pending.eta());
    let h_bar = masked_terminal_expression(equality, pending.alpha(), [p_bar, q_bar, r_at, s_at]);
    assert_eq!(h_bar + c_q, claim);
    assert_ne!(h_bar + c_q + E::ONE, claim);

    // Independently rebuilt deterministic primitive inputs; no private phase access.
    let diagnostic = prepare_source_masks(engine.config(), &vk, &expected, raw_masks(), source_limits()).unwrap();
    let terms = diagnostic.at_eta(pending.eta()).unwrap();
    let [u_at, v_at] = terms.aggregate();
    let z_at: E = pending.eta().iter().enumerate()
        .map(|(i, &point)| quartic_value(quartic_free(i), point)).sum();
    assert_eq!(c_q, z_at - equality * r_at * (u_at + (s_at + pending.alpha()) * v_at));

    // Native combined source polynomial domain sum and its final Boolean recurrence.
    let native = &messages.native_batch;
    assert_eq!(native.numerator_term_per_air.len(), 2);
    assert_eq!(native.denominator_term_per_air.len(), 2);
    assert_eq!(native.numerator_term_per_air.iter().copied().sum::<E>(), p_bar);
    assert_eq!(native.univariate_round_coeffs.len(), 61);
    let mut initial = E::ZERO;
    let mut mu_power = E::ONE;
    for (&p, &q) in native.numerator_term_per_air.iter().zip(&native.denominator_term_per_air) {
        initial += mu_power * p;
        mu_power *= pending.mu();
        initial += mu_power * q;
        mu_power *= pending.mu();
    }
    let domain_sum: E = native.univariate_round_coeffs.iter().step_by(16).copied().sum::<E>()
        * E::from_u32(16);
    assert_eq!(domain_sum, initial);
    let before_boolean = polynomial(&native.univariate_round_coeffs, pending.batch_point()[0]);
    let values = native.boolean_round_evals;
    let final_claim = interpolate_terminal_quartic(&[
        before_boolean - values[0], values[0], values[1], values[2], values[3],
    ], pending.batch_point()[1]).unwrap();
    assert_eq!(final_claim, pending.native_claim());
    // One fresh PUBLIC-record transcript calculation, never a producer replay/clone.
    let mut public_reader = engine.initial_transcript();
    check_public_chronology(&mut public_reader, &vk, messages, pending);
    assert_eq!(next_sample(&mut producer), next_sample(&mut public_reader));
    // No Cb/raw E getter, independent-mask opening, column opening or acceptance claim.
}

fn observe_bits<TS: FiatShamirTranscript<SC>>(transcript: &mut TS, bytes: &[u8]) {
    for &byte in bytes {
        for bit in 0..8 { transcript.observe(F::from_bool(byte & (1 << bit) != 0)); }
    }
}

fn next_sample<TS: FiatShamirTranscript<SC>>(transcript: &mut TS) -> E {
    transcript.sample_ext()
}

// Test-local public chronology checker. It returns no proof authority, authenticates
// neither pending source identities nor hidden Cb, and uses no witness/PCS access.
fn check_public_chronology<TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    vk: &MultiStarkVerifyingKey<SC>,
    messages: &JointSourceMessages<SC>,
    pending: &PendingJointCorrectionRelation<SC>,
) {
    transcript.observe_commit(vk.pre_hash);
    transcript.observe_commit(messages.common_main_commit);
    for (air_id, air) in vk.inner.per_air.iter().enumerate() {
        let data = &messages.trace_vdata[air_id];
        if !air.is_required { transcript.observe(F::from_bool(data.is_some())); }
        if let Some(data) = data {
            assert!(air.preprocessed_data.is_none()); // Exact selected existing fixture.
            assert!(data.cached_commitments.is_empty());
            transcript.observe(F::from_usize(data.log_height));
        }
        for &value in &messages.public_values[air_id] { transcript.observe(value); }
    }
    observe_bits(transcript, b"z0/joint-source-corrections/v1");
    transcript.observe_commit(vk.pre_hash);
    for value in [512u64, 9, 1, 4, 8, 2, 3, 10, 6] {
        observe_bits(transcript, &value.to_le_bytes());
    }
    for (role, &root) in messages.primitive_roots.iter().enumerate() {
        transcript.observe(F::from_usize(role));
        transcript.observe_commit(root);
    }
    assert!(transcript.check_witness(vk.inner.params.logup.pow_bits, messages.source_logup_pow_witness));
    let source_alpha: E = transcript.sample_ext();
    let _source_beta: E = transcript.sample_ext();
    assert_eq!(source_alpha + messages.native_batch.denominator_term_per_air.iter().copied().sum::<E>(),
        messages.terminal.terminal_values[1]);

    let context = pending.context();
    observe_bits(transcript, b"z0/masked-terminal/context/v1");
    observe_bits(transcript, &(context.leaf_count() as u64).to_le_bytes());
    observe_bits(transcript, &(context.rounds() as u64).to_le_bytes());
    for (role, identity) in [
        (1u8, context.source_binding_id()), (2, context.outer_context()),
        (3, context.layout_id()), (4, context.mask_roots()[0]), (5, context.mask_roots()[1]),
    ] {
        observe_bits(transcript, &[role]);
        transcript.observe_commit(identity);
    }
    let (pstar, qstar, xi) = verify_gkr::<SC, TS>(&messages.terminal.gkr, transcript, 9).unwrap();
    assert_eq!(xi.as_slice(), pending.xi());
    observe_bits(transcript, b"z0/masked-terminal/quartic/v1");
    transcript.observe_ext(pstar);
    transcript.observe_ext(qstar);
    for &coordinate in &xi { transcript.observe_ext(coordinate); }
    assert_eq!(next_sample(transcript), pending.alpha());
    for (values, &point) in messages.terminal.round_evals.iter().zip(pending.eta()) {
        for &value in values { transcript.observe_ext(value); }
        assert_eq!(next_sample(transcript), point);
    }
    observe_bits(transcript, b"z0/joint-source/quartic-endpoint/v1");
    for value in messages.terminal.terminal_values { transcript.observe_ext(value); }
    assert_eq!(next_sample(transcript), pending.lambda());
    for (&p, &q) in messages.native_batch.numerator_term_per_air.iter()
        .zip(&messages.native_batch.denominator_term_per_air) {
        transcript.observe_ext(p);
        transcript.observe_ext(q);
    }
    assert_eq!(next_sample(transcript), pending.mu());
    for &value in &messages.native_batch.univariate_round_coeffs { transcript.observe_ext(value); }
    assert_eq!(next_sample(transcript), pending.batch_point()[0]);
    for value in messages.native_batch.boolean_round_evals { transcript.observe_ext(value); }
    assert_eq!(next_sample(transcript), pending.batch_point()[1]);
}

//! Native GKR and quartic masked-terminal correctness tests with pending obligations.
//!
//! Fixed synthetic source/mask tables and identity labels are test fixtures. Evaluating them
//! here does not authenticate a production opening or the original per-AIR LogUp derivation.
//! Every successful reduction still leaves those obligations pending. No accepting callback,
//! private-payment proof, whole-view hiding, entropy or security-strength claim is tested.
//! The prior masked-leaf view law does not extend to this ordinary quartic transcript or its
//! exposed terminal P/Q/R/S values. Joint hiding of these additional messages remains open.
//!
//! Fixtures use only N=2/4/8 and the actual supported extensions of degrees 6 and 10.
//! Four tests call the new prover 22 times and verifier 64 times. These include 8 actual
//! fractional_sumcheck and 30 actual verify_gkr calls. Largest visible tree/work shapes
//! are 16 Frac entries and 40 extension elements. These are not a peak RAM certificate.
//! Authors do not execute this program, compilers, formatters, proofs or RNG programs.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing},
    poly_common::{
        eval_mle_evals_at_point, evals_eq_hypercube_serial, horner_eval,
    },
    prover::{
        error::LogupZerocheckError,
        masked_terminal::{
            interpolate_terminal_quartic, masked_terminal_expression, prove_masked_terminal,
            verify_masked_terminal, MaskOracleRole, MaskedTerminalContext, MaskedTerminalError,
            MaskedTerminalReductionProof, MaskedTerminalTables, PendingMaskedTerminal,
        },
        sumcheck::sumcheck_round_poly_evals,
        ColMajorMatrix,
    },
    FiatShamirTranscript, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{
    p24_duplex_sponge, P24DuplexSponge, Pq128InnerConfig, Rom128InnerConfig, F,
};

const MAX_LEAVES: usize = 8;
const QUARTIC_COEFFICIENTS: [i64; 5] = [-17, 45, 35, -13, -6];
const QUARTIC_NODES: [i64; 5] = [-17, 44, 13, -404, -1645];
const ALPHA_ZERO_NODES: [i64; 5] = [-9, 0, -175, -864, -2541];
const ROOT_EF6: [i64; 6] = [3_326_400, 2_217_600, 554_400, 0, 25_200, 100_800];
const ROOT_EF10: [i64; 10] = [0, 0, 0, 0, 25_200, 100_800, 151_200, 100_800, 25_200, 0];

fn scalar<EF: PrimeCharacteristicRing>(value: i64) -> EF {
    if value < 0 { -EF::from_u64(value.unsigned_abs()) } else { EF::from_u64(value as u64) }
}

fn transcript<SC>() -> P24DuplexSponge
where
    SC: StarkProtocolConfig<F = F>,
    P24DuplexSponge: FiatShamirTranscript<SC>,
{
    let mut transcript = p24_duplex_sponge();
    <P24DuplexSponge as FiatShamirTranscript<SC>>::observe(&mut transcript, F::from_u32(0x5445));
    <P24DuplexSponge as FiatShamirTranscript<SC>>::observe(&mut transcript, F::from_u32(0x524d));
    transcript
}

// Independent low-bit Boolean-weight evaluation used only for synthetic test tables.
fn fixture_mle<EF: Field>(table: &[EF], point: &[EF]) -> EF {
    assert_eq!(table.len(), 1usize << point.len());
    table.iter().enumerate().map(|(index, &value)| {
        let weight = point.iter().enumerate().fold(EF::ONE, |weight, (bit, &x)| {
            weight * if (index >> bit) & 1 == 1 { x } else { EF::ONE - x }
        });
        value * weight
    }).sum()
}

fn fixture_eq<EF: Field>(left: &[EF], right: &[EF]) -> EF {
    assert_eq!(left.len(), right.len());
    left.iter().zip(right).fold(EF::ONE, |weight, (&a, &b)| {
        weight * (a * b + (EF::ONE - a) * (EF::ONE - b))
    })
}

fn literal_helpers<EF: Field + BasedVectorSpace<F>>() {
    let alpha = scalar::<EF>(2);
    let nodes = QUARTIC_NODES.map(scalar::<EF>);
    let coefficients = QUARTIC_COEFFICIENTS.map(scalar::<EF>);
    let x = EF::from_basis_coefficients_fn(|i| if i == 1 { F::ONE } else { F::ZERO });
    for y in 0..=5 {
        let point = EF::from_usize(y);
        let inputs = [
            EF::ONE + scalar::<EF>(2) * point,
            scalar::<EF>(2) + point,
            scalar::<EF>(3) + point,
            EF::ONE - scalar::<EF>(2) * point,
        ];
        let eq = -EF::ONE + scalar::<EF>(3) * point;
        let expected = horner_eval::<EF, EF, EF>(&coefficients, point);
        assert_eq!(masked_terminal_expression(eq, alpha, inputs), expected);
        assert_eq!(interpolate_terminal_quartic(&nodes, point).unwrap(), expected);
        if y <= 4 {
            assert_eq!(expected, nodes[y]);
            assert_eq!(
                masked_terminal_expression(eq, EF::ZERO, inputs),
                scalar::<EF>(ALPHA_ZERO_NODES[y]),
            );
        } else {
            assert_eq!(expected, scalar::<EF>(-4292));
        }
    }
    assert_eq!(
        interpolate_terminal_quartic(&nodes, x).unwrap(),
        horner_eval::<EF, EF, EF>(&coefficients, x),
    );
    assert_eq!(nodes[0] + nodes[1], scalar::<EF>(27));
    assert_eq!(
        masked_terminal_expression(EF::ZERO, alpha, [
            scalar::<EF>(7), scalar::<EF>(11), scalar::<EF>(13), scalar::<EF>(5),
        ]),
        scalar::<EF>(20),
    );
    assert_eq!(
        masked_terminal_expression(EF::ZERO, EF::ZERO, [EF::ONE; 4]),
        EF::ZERO,
    );
    assert_eq!(interpolate_terminal_quartic(&[EF::ZERO; 5], x).unwrap(), EF::ZERO);

    // Exercise the actual native round-polynomial routine at degree four.
    // Columns are equality weight, P, Q, R, S, each in original low-bit order.
    let matrix = ColMajorMatrix::new(
        [-1, 2, 1, 3, 2, 3, 3, 4, 1, -1].map(scalar::<EF>).to_vec(), 5,
    );
    let [round] = sumcheck_round_poly_evals(1, 4, &[matrix.as_view()], |_, _, rows| {
        let row = &rows[0];
        [masked_terminal_expression(row[0], alpha, [row[1], row[2], row[3], row[4]])]
    });
    assert_eq!(round, nodes[1..]);
    assert_eq!(scalar::<EF>(27) - round[0], nodes[0]);

    let point2 = [scalar::<EF>(2), scalar::<EF>(3)];
    let weights2 = [2, -4, -3, 6].map(scalar::<EF>);
    assert_eq!(evals_eq_hypercube_serial(&point2), weights2);
    let table = [5, 7, 11, 13].map(scalar::<EF>);
    assert_eq!(fixture_mle(&table, &point2), scalar::<EF>(27));
    assert_eq!(fixture_mle(&table, &[point2[1], point2[0]]), scalar::<EF>(23));
    assert_eq!(eval_mle_evals_at_point(&mut table.clone(), &point2), scalar::<EF>(27));
    let point3 = [scalar::<EF>(2), scalar::<EF>(3), scalar::<EF>(4)];
    assert_eq!(
        evals_eq_hypercube_serial(&point3),
        [-6, 12, 9, -18, 8, -16, -12, 24].map(scalar::<EF>),
    );

    // Deterministic terminal-equation failure for the 7-versus-9 shortcut.
    // At GKR point xi=2, masked Q=[1,4] has MLE 7, whereas R(2)*Q(2)=9.
    // With alpha=1 and P=S=0, the correct h has nodes [-1,8,45,128,275].
    // The shortcut incorrectly infers h(0)=9-h(1)=1. At terminal point 5 it gives
    // 506 instead of the actual eq(2,5)*R(5)*Q(5)=14*6*6=504.
    let correct = [-1, 8, 45, 128, 275].map(scalar::<EF>);
    let shortcut = [1, 8, 45, 128, 275].map(scalar::<EF>);
    let correct_terminal = interpolate_terminal_quartic(&correct, scalar::<EF>(5)).unwrap();
    let shortcut_terminal = interpolate_terminal_quartic(&shortcut, scalar::<EF>(5)).unwrap();
    let actual_terminal = masked_terminal_expression(scalar::<EF>(14), EF::ONE, [
        EF::ZERO, scalar::<EF>(6), scalar::<EF>(6), EF::ZERO,
    ]);
    assert_eq!(correct[0] + correct[1], scalar::<EF>(7));
    assert_eq!(shortcut[0] + shortcut[1], scalar::<EF>(9));
    assert_eq!(correct_terminal, scalar::<EF>(504));
    assert_eq!(shortcut_terminal, scalar::<EF>(506));
    assert_eq!(correct_terminal, actual_terminal);
    assert_ne!(shortcut_terminal, actual_terminal);
}

struct Fixture<EF> {
    p: Vec<EF>,
    q: Vec<EF>,
    r: Vec<EF>,
    s: Vec<EF>,
    masked_p: Vec<EF>,
    masked_q: Vec<EF>,
}

impl<EF: Field + BasedVectorSpace<F>> Fixture<EF> {
    fn new(n: usize) -> Self {
        assert!(matches!(n, 2 | 4 | 8));
        if n == 2 {
            return Self {
                p: vec![EF::ZERO; 2],
                q: [1, 2].map(scalar::<EF>).to_vec(),
                r: [1, 2].map(scalar::<EF>).to_vec(),
                s: vec![EF::ZERO; 2],
                masked_p: vec![EF::ZERO; 2],
                masked_q: [1, 4].map(scalar::<EF>).to_vec(),
            };
        }
        let x = EF::from_basis_coefficients_fn(|i| if i == 1 { F::ONE } else { F::ZERO });
        let mut out = Self { p: vec![], q: vec![], r: vec![], s: vec![], masked_p: vec![], masked_q: vec![] };
        for i in 0..4 {
            let q = scalar::<EF>([2, 3, 5, 7][i]) * x;
            out.p.push(scalar::<EF>([1, 2, -1, -2][i]) * q);
            out.q.push(q);
            out.r.push(scalar::<EF>([2, 3, 4, 5][i]) * (EF::ONE + x));
            out.s.push(scalar::<EF>([3, -4, 3, -2][i]));
            out.masked_p.push(scalar::<EF>([16, -18, 40, -140][i]) * (x + x * x));
            out.masked_q.push(scalar::<EF>([4, 9, 20, 35][i]) * (x + x * x));
        }
        if n == 8 {
            let x2 = x * x;
            for i in 0..4 {
                let q = scalar::<EF>([11, 13, 17, 19][i]) * x2;
                out.p.push(scalar::<EF>([3, 4, -3, -4][i]) * q);
                out.q.push(q);
                out.r.push(scalar::<EF>([6, 7, 8, 9][i]) * (EF::ONE + x2));
                out.s.push(scalar::<EF>([1, -2, 4, -3][i]));
                out.masked_p.push(scalar::<EF>([264, 182, 136, -1197][i]) * (x2 + x2 * x2));
                out.masked_q.push(scalar::<EF>([66, 91, 136, 171][i]) * (x2 + x2 * x2));
            }
        }
        out
    }

    fn tables(&self) -> MaskedTerminalTables<'_, EF> {
        MaskedTerminalTables { p: &self.p, q: &self.q, r: &self.r, s: &self.s }
    }

    fn evaluations(&self, point: &[EF]) -> [EF; 4] {
        [
            fixture_mle(&self.p, point), fixture_mle(&self.q, point),
            fixture_mle(&self.r, point), fixture_mle(&self.s, point),
        ]
    }
}

#[derive(Clone, Copy)]
struct Labels {
    source: [F; 16],
    outer: [F; 16],
    layout: [F; 16],
    masks: [[F; 16]; 2],
}

impl Labels {
    fn new(n: usize) -> Self {
        Self {
            source: [F::from_usize(100 + n); 16],
            outer: [F::from_u32(200); 16],
            layout: [F::from_usize(300 + n); 16],
            masks: [[F::from_usize(400 + n); 16], [F::from_usize(500 + n); 16]],
        }
    }
}

fn context<SC>(n: usize, labels: Labels) -> MaskedTerminalContext<SC>
where
    SC: StarkProtocolConfig<F = F, Digest = [F; 16]>,
{
    MaskedTerminalContext::new(
        n, MAX_LEAVES, labels.source, labels.outer, labels.layout, labels.masks,
    ).unwrap()
}

fn assert_digest(actual: impl AsRef<[F]>, expected: [F; 16]) {
    assert_eq!(actual.as_ref(), expected.as_slice());
}

fn assert_pending_identities<SC>(pending: &PendingMaskedTerminal<SC>, labels: Labels, n: usize)
where
    SC: StarkProtocolConfig<F = F, Digest = [F; 16]>,
{
    assert_eq!(pending.context().leaf_count(), n);
    assert_eq!(pending.context().rounds(), n.trailing_zeros() as usize);
    assert_digest(pending.context().source_binding_id(), labels.source);
    assert_digest(pending.context().outer_context(), labels.outer);
    assert_digest(pending.context().layout_id(), labels.layout);
    let original = pending.original_interaction_derivation();
    assert_digest(original.source_binding_id(), labels.source);
    assert_digest(original.outer_context(), labels.outer);
    assert_digest(original.layout_id(), labels.layout);
    assert_eq!(original.point(), pending.point());
    assert_eq!(original.claims(), [pending.evaluations()[0], pending.evaluations()[1]]);
    let masks = pending.mask_openings();
    assert_eq!(masks[0].role(), MaskOracleRole::Scale);
    assert_eq!(masks[1].role(), MaskOracleRole::Offset);
    for i in 0..2 {
        assert_digest(masks[i].commitment(), labels.masks[i]);
        assert_eq!(masks[i].point(), pending.point());
        assert_eq!(masks[i].value(), pending.evaluations()[i + 2]);
    }
}

// These assertions resolve nothing in production. They compare only the pending output
// against explicitly owned synthetic tables, without an accepting callback or PCS verifier.
fn assert_fixture_equations<SC>(pending: &PendingMaskedTerminal<SC>, fixture: &Fixture<SC::EF>)
where
    SC: StarkProtocolConfig<F = F, Digest = [F; 16]>,
    SC::EF: BasedVectorSpace<F>,
{
    assert_eq!(pending.gkr_claims(), [
        fixture_mle(&fixture.masked_p, pending.gkr_point()),
        fixture_mle(&fixture.masked_q, pending.gkr_point()),
    ]);
    let evaluations = fixture.evaluations(pending.point());
    assert_eq!(pending.evaluations(), evaluations);
    assert_eq!(pending.equality_weight(), fixture_eq(pending.gkr_point(), pending.point()));
    assert_eq!(
        pending.terminal_claim(),
        masked_terminal_expression(pending.equality_weight(), pending.alpha(), evaluations),
    );
}

fn copy_proof<SC: StarkProtocolConfig>(
    proof: &MaskedTerminalReductionProof<SC>,
) -> MaskedTerminalReductionProof<SC> {
    MaskedTerminalReductionProof {
        gkr: proof.gkr.clone(),
        round_evals: proof.round_evals.clone(),
        terminal_evals: proof.terminal_evals,
    }
}

fn native_pending_controls<SC>(root_coefficients: &[i64])
where
    SC: StarkProtocolConfig<F = F, Digest = [F; 16]>,
    SC::EF: BasedVectorSpace<F>,
    P24DuplexSponge: FiatShamirTranscript<SC>,
{
    for n in [2, 4, 8] {
        let fixture = Fixture::<SC::EF>::new(n);
        let labels = Labels::new(n);
        let context = context::<SC>(n, labels);
        let start = transcript::<SC>();
        let mut prover_transcript = start.clone();
        let proof = prove_masked_terminal::<SC, _>(&mut prover_transcript, &context, fixture.tables()).unwrap();
        let mut verifier_transcript = start.clone();
        let pending = verify_masked_terminal::<SC, _>(&mut verifier_transcript, &context, &proof).unwrap();
        assert_pending_identities(&pending, labels, n);
        assert_fixture_equations(&pending, &fixture);
        assert_eq!(proof.round_evals.len(), n.trailing_zeros() as usize);
        assert_eq!(pending.point().len(), proof.round_evals.len());
        assert_eq!(
            <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut prover_transcript),
            <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut verifier_transcript),
        );
        if n == 2 {
            assert_eq!(proof.gkr.q0_claim, scalar::<SC::EF>(4));
        } else if n == 4 {
            assert_eq!(<SC::EF as BasedVectorSpace<F>>::DIMENSION, root_coefficients.len());
            let literal_root = SC::EF::from_basis_coefficients_fn(|i| scalar::<F>(root_coefficients[i]));
            assert_eq!(proof.gkr.q0_claim, literal_root);
        }

        let mut root_zero = copy_proof(&proof);
        root_zero.gkr.q0_claim = SC::EF::ZERO;
        assert!(matches!(
            verify_masked_terminal::<SC, _>(&mut start.clone(), &context, &root_zero),
            Err(MaskedTerminalError::ZeroRootDenominator)
        ));
        let mut pow = copy_proof(&proof);
        pow.gkr.logup_pow_witness = F::ONE;
        assert!(matches!(
            verify_masked_terminal::<SC, _>(&mut start.clone(), &context, &pow),
            Err(MaskedTerminalError::ReservedPowWitness)
        ));
        let mut gkr_tamper = copy_proof(&proof);
        gkr_tamper.gkr.claims_per_layer[0].p_xi_0 += SC::EF::ONE;
        assert!(verify_masked_terminal::<SC, _>(&mut start.clone(), &context, &gkr_tamper).is_err());
        let mut layer_count = copy_proof(&proof);
        layer_count.gkr.claims_per_layer.pop();
        assert!(verify_masked_terminal::<SC, _>(&mut start.clone(), &context, &layer_count).is_err());
        let mut missing_round = copy_proof(&proof);
        missing_round.round_evals.pop();
        assert!(matches!(
            verify_masked_terminal::<SC, _>(&mut start.clone(), &context, &missing_round),
            Err(MaskedTerminalError::ProofShape { .. })
        ));
        let mut extra_round = copy_proof(&proof);
        extra_round.round_evals.push([SC::EF::ZERO; 4]);
        assert!(matches!(
            verify_masked_terminal::<SC, _>(&mut start.clone(), &context, &extra_round),
            Err(MaskedTerminalError::ProofShape { .. })
        ));

        if n == 2 {
            // A terminal-value change can be invisible to the scalar equation when a
            // coefficient is zero. Native refusal or an unmatched P/Q/R/S opening claim
            // is the right result. No pending value is treated as authenticated.
            for index in 0..4 {
                let mut terminal_tamper = copy_proof(&proof);
                terminal_tamper.terminal_evals[index] += SC::EF::ONE;
                match verify_masked_terminal::<SC, _>(&mut start.clone(), &context, &terminal_tamper) {
                    Err(_) => (),
                    Ok(still_pending) => {
                        assert_eq!(still_pending.point(), pending.point());
                        assert_ne!(
                            still_pending.evaluations()[index],
                            fixture.evaluations(still_pending.point())[index],
                        );
                    }
                }
            }
            for index in 0..5 {
                let mut wrong = labels;
                match index {
                    0 => wrong.source[0] += F::ONE,
                    1 => wrong.outer[0] += F::ONE,
                    2 => wrong.layout[0] += F::ONE,
                    3 => wrong.masks[0][0] += F::ONE,
                    4 => wrong.masks.swap(0, 1),
                    _ => unreachable!(),
                }
                let wrong_context = self::context::<SC>(n, wrong);
                if let Ok(still_pending) = verify_masked_terminal::<SC, _>(
                    &mut start.clone(), &wrong_context, &proof,
                ) {
                    assert_pending_identities(&still_pending, wrong, n);
                }
            }
        } else {
            let mut subround_count = copy_proof(&proof);
            subround_count.gkr.sumcheck_polys[0].clear();
            assert!(verify_masked_terminal::<SC, _>(
                &mut start.clone(), &context, &subround_count,
            ).is_err());
        }
    }

    for count in [0, 1, 3] {
        let labels = Labels::new(count);
        assert!(matches!(
            MaskedTerminalContext::<SC>::new(
                count, MAX_LEAVES, labels.source, labels.outer, labels.layout, labels.masks,
            ),
            Err(MaskedTerminalError::LeafCount { actual }) if actual == count
        ));
    }
    let labels = Labels::new(8);
    assert!(matches!(
        MaskedTerminalContext::<SC>::new(
            8, 7, labels.source, labels.outer, labels.layout, labels.masks,
        ),
        Err(MaskedTerminalError::LeafLimit { actual: 8, maximum: 7 })
    ));

    let fixture = Fixture::<SC::EF>::new(2);
    let labels = Labels::new(2);
    let context = context::<SC>(2, labels);
    let start = transcript::<SC>();
    for index in 0..4 {
        let mut tables = fixture.tables();
        match index {
            0 => tables.p = &fixture.p[..1],
            1 => tables.q = &fixture.q[..1],
            2 => tables.r = &fixture.r[..1],
            3 => tables.s = &fixture.s[..1],
            _ => unreachable!(),
        }
        assert!(matches!(
            prove_masked_terminal::<SC, _>(&mut start.clone(), &context, tables),
            Err(MaskedTerminalError::TableLength { .. })
        ));
    }
    let zero = [SC::EF::ZERO, SC::EF::ONE];
    assert!(matches!(
        prove_masked_terminal::<SC, _>(&mut start.clone(), &context, MaskedTerminalTables {
            p: &fixture.p, q: &zero, r: &fixture.r, s: &fixture.s,
        }),
        Err(MaskedTerminalError::ZeroDenominator { index: 0 })
    ));
    assert!(matches!(
        prove_masked_terminal::<SC, _>(&mut start.clone(), &context, MaskedTerminalTables {
            p: &fixture.p, q: &fixture.q, r: &zero, s: &fixture.s,
        }),
        Err(MaskedTerminalError::ZeroScale { index: 0 })
    ));
    let ones = [SC::EF::ONE; 2];
    let nonzero_p = [SC::EF::ONE, SC::EF::ZERO];
    assert!(matches!(
        prove_masked_terminal::<SC, _>(&mut start.clone(), &context, MaskedTerminalTables {
            p: &nonzero_p, q: &ones, r: &ones, s: &fixture.s,
        }),
        Err(MaskedTerminalError::NativeFractionalSumcheck(LogupZerocheckError::NonZeroRootSum))
    ));
    // These offsets would hide a nonzero original sum by producing zero masked P.
    // The explicit zero-sum offset constraint must refuse them before any reduction.
    let cancel_p = [-SC::EF::ONE, SC::EF::ZERO];
    let nonzero_s = [SC::EF::ONE, SC::EF::ZERO];
    assert!(matches!(
        prove_masked_terminal::<SC, _>(&mut start.clone(), &context, MaskedTerminalTables {
            p: &cancel_p, q: &ones, r: &ones, s: &nonzero_s,
        }),
        Err(MaskedTerminalError::NonZeroOffsetSum)
    ));
}

#[test]
fn ef6_literal_quartic_and_lowbit_orientation() {
    literal_helpers::<openvm_stark_sdk::config::pq::Ef6>();
}

#[test]
fn ef10_literal_quartic_and_lowbit_orientation() {
    literal_helpers::<openvm_stark_sdk::config::pq::Ef10>();
}

#[test]
fn ef6_native_reduction_to_pending_obligations() {
    native_pending_controls::<Rom128InnerConfig>(&ROOT_EF6);
}

#[test]
fn ef10_native_reduction_to_pending_obligations() {
    native_pending_controls::<Pq128InnerConfig>(&ROOT_EF10);
}

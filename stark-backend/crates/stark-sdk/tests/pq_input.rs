//! Focused native input-boundary regressions. Local fixture budgets are not chain policy.
//! Security assumptions and joint proof privacy remain outside this admission boundary.
#![cfg(all(feature = "pq128", feature = "cpu-backend"))]

use openvm_stark_backend::{
    codec::{EncodableConfig, Encode},
    p3_field::PrimeCharacteristicRing,
    test_utils::{FibFixture, TestFixture},
    StarkEngine,
};
use openvm_stark_sdk::config::pq::{
    pq_app_params, Pq128RootConfig, PqConfig, PqCpuEngine, PqExpectedAirPublicValues,
    PqExpectedAirTrace, PqParamSet, PqProofInputError, PqProofInputLimits, PqPublicValuesError,
    PqVerifier, PqVerifyError, F,
};

type SC = Pq128RootConfig;

/// The backend codec version (z0 fork: a distinct version for ZK proofs under feature `zk`).
const CODEC_VERSION: u32 = (if cfg!(feature = "zk") { 0x7a6b_0003 } else { 3 })
    | if cfg!(feature = "compact-proof") { 0x0100_0000 } else { 0 };

fn statement() -> Vec<PqExpectedAirPublicValues> {
    // Independent host statement: the 16-row Fibonacci fixture has F_16 = 987.
    vec![PqExpectedAirPublicValues::present(
        0,
        vec![F::ZERO, F::ONE, F::from_u32(987)],
    )]
}

fn traces() -> Vec<PqExpectedAirTrace> {
    vec![PqExpectedAirTrace::present(0, 4)]
}

fn verifier() -> PqVerifier<SC> {
    let params = pq_app_params(12).unwrap();
    let engine = PqCpuEngine::<SC>::new(params.clone());
    let (_, vk) = FibFixture::new(0, 1, 16).keygen(&engine);
    PqVerifier::new(
        PqParamSet {
            config_id: SC::CONFIG_ID.into(),
            target: openvm_stark_backend::soundness::pq::PqTarget::QROM_128,
            params,
        },
        vk,
    )
    .unwrap()
}

fn limits(verifier: &PqVerifier<SC>) -> PqProofInputLimits {
    PqProofInputLimits {
        // Test-local byte policy, not a library/chain default (ZK proofs are larger: ZK columns in
        // the common-main openings, the blinded batch round).
        max_proof_bytes: if cfg!(feature = "zk") { 1 << 22 } else { 1 << 20 },
        max_decode_items: verifier.proof_decode_item_bound().unwrap(),
    }
}

/// Manually encoded bounded preamble, used only to test refusals before proving/verification.
fn trace_header(bitmap: u8, cached_count: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    CODEC_VERSION.encode(&mut bytes).unwrap(); // Reviewed backend codec version.
    SC::encode_digest(&Default::default(), &mut bytes).unwrap();
    1usize.encode(&mut bytes).unwrap();
    bitmap.encode(&mut bytes).unwrap();
    4usize.encode(&mut bytes).unwrap();
    cached_count.encode(&mut bytes).unwrap();
    bytes
}

fn preamble() -> Vec<u8> {
    let mut bytes = trace_header(1, 0); // Present AIR 0 with no cached commitments.
    1usize.encode(&mut bytes).unwrap();
    SC::encode_base_field_slice(&[F::ZERO, F::ONE, F::from_u32(987)], &mut bytes).unwrap();
    bytes
}

#[test]
fn pq_native_input_verifies_exact_statement_shape_and_eof() {
    let params = pq_app_params(12).unwrap();
    let engine = PqCpuEngine::<SC>::new(params.clone());
    let (vk, proof) = FibFixture::new(0, 1, 16).keygen_and_prove(&engine);
    let verifier = PqVerifier::new(
        PqParamSet {
            config_id: SC::CONFIG_ID.into(),
            target: openvm_stark_backend::soundness::pq::PqTarget::QROM_128,
            params,
        },
        vk,
    )
    .unwrap();
    let bytes = proof.encode_to_vec().unwrap();
    let limits = limits(&verifier);
    verifier
        .verify_bytes_with_public_values(&bytes, &statement(), &traces(), limits)
        .expect("actual verifier accepts the independently fixed statement and trace shape");

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&trailing, &statement(), &traces(), limits),
        Err(PqVerifyError::Input(PqProofInputError::Decode(_)))
    ));
    assert!(matches!(
        verifier.verify_bytes_with_public_values(
            &bytes[..bytes.len() - 1],
            &statement(),
            &traces(),
            limits
        ),
        Err(PqVerifyError::Input(PqProofInputError::Decode(_)))
    ));
    let mut wrong_statement = statement();
    wrong_statement[0].public_values.as_mut().unwrap()[2] += F::ONE;
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&bytes, &wrong_statement, &traces(), limits),
        Err(PqVerifyError::Input(PqProofInputError::PublicValues(
            PqPublicValuesError::ValuesMismatch { air_id: 0 }
        )))
    ));
    let wrong_trace = vec![PqExpectedAirTrace::present(0, 5)];
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&bytes, &statement(), &wrong_trace, limits),
        Err(PqVerifyError::Input(PqProofInputError::TraceShape {
            air_id: 0,
            field: "log_height",
            ..
        }))
    ));

    // A well-shaped encoding is not an accepting verdict: cryptographic verification still runs.
    let mut tampered = proof;
    tampered.whir_proof.final_poly[0] += openvm_stark_sdk::config::pq::Ef10::ONE;
    let tampered = tampered.encode_to_vec().unwrap();
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&tampered, &statement(), &traces(), limits),
        Err(PqVerifyError::Proof(_))
    ));
}

#[test]
fn pq_native_input_enforces_local_budgets_and_independent_profile() {
    let verifier = verifier();
    let bytes = preamble();
    let policy = limits(&verifier);
    let byte_limit = PqProofInputLimits {
        max_proof_bytes: bytes.len() - 1,
        ..policy
    };
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&bytes, &statement(), &traces(), byte_limit),
        Err(PqVerifyError::Input(PqProofInputError::ByteLimit { .. }))
    ));
    let item_limit = PqProofInputLimits {
        max_decode_items: policy.max_decode_items - 1,
        ..policy
    };
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&[], &statement(), &traces(), item_limit),
        Err(PqVerifyError::Input(
            PqProofInputError::DecodeItemLimit { .. }
        ))
    ));
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&[], &statement(), &[], policy),
        Err(PqVerifyError::Input(PqProofInputError::Shape {
            field: "expected trace AIR count",
            ..
        }))
    ));
    let wrong_id = vec![PqExpectedAirTrace::present(1, 4)];
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&[], &statement(), &wrong_id, policy),
        Err(PqVerifyError::Input(PqProofInputError::Shape {
            field: "expected trace AIR id",
            ..
        }))
    ));
    assert!(matches!(
        verifier.verify_bytes_with_public_values(
            &[],
            &statement(),
            &[PqExpectedAirTrace::absent(0)],
            policy
        ),
        Err(PqVerifyError::Input(PqProofInputError::InvalidProfile(_)))
    ));
    assert!(matches!(
        verifier.verify_bytes_with_public_values(
            &[],
            &[PqExpectedAirPublicValues::absent(0)],
            &[PqExpectedAirTrace::absent(0)],
            policy,
        ),
        Err(PqVerifyError::Input(PqProofInputError::InvalidProfile(_)))
    ));
    let mut changed = bytes.clone();
    changed[..4].copy_from_slice(&4u32.to_le_bytes());
    assert!(matches!(
        verifier.verify_bytes_with_public_values(&changed, &statement(), &traces(), policy),
        Err(PqVerifyError::Input(PqProofInputError::CodecVersion {
            actual: 4,
            ..
        }))
    ));
    assert!(matches!(
        verifier.verify_bytes_with_public_values(
            &trace_header(0, 0),
            &statement(),
            &traces(),
            policy,
        ),
        Err(PqVerifyError::Input(PqProofInputError::Shape {
            field: "proof presence bitmap",
            ..
        }))
    ));
    assert!(matches!(
        verifier.verify_bytes_with_public_values(
            &trace_header(1, u32::MAX as usize),
            &statement(),
            &traces(),
            policy,
        ),
        Err(PqVerifyError::Input(PqProofInputError::TraceShape {
            air_id: 0,
            field: "cached commitment count",
            ..
        }))
    ));
    let mut oversized_air_count = Vec::new();
    CODEC_VERSION.encode(&mut oversized_air_count).unwrap();
    SC::encode_digest(&Default::default(), &mut oversized_air_count).unwrap();
    (u32::MAX as usize)
        .encode(&mut oversized_air_count)
        .unwrap();
    assert!(matches!(
        verifier.verify_bytes_with_public_values(
            &oversized_air_count,
            &statement(),
            &traces(),
            policy
        ),
        Err(PqVerifyError::Input(PqProofInputError::Shape {
            field: "proof trace AIR count",
            ..
        }))
    ));
}

fn empty_gkr_and_batch_prefix(bytes: &mut Vec<u8>, batch_rounds: usize) {
    SC::encode_base_field(&F::ZERO, bytes).unwrap();
    SC::encode_extension_field(&openvm_stark_sdk::config::pq::Ef10::ZERO, bytes).unwrap();
    0usize.encode(bytes).unwrap(); // GKR claim layers, valid for the no-interaction key.
    0usize.encode(bytes).unwrap(); // Batch numerator/denominator terms.
    0usize.encode(bytes).unwrap(); // Batch univariate coefficients.
    batch_rounds.encode(bytes).unwrap();
}

#[test]
fn pq_native_input_refuses_forged_zero_width_nested_loop_counts() {
    let verifier = verifier();
    let policy = limits(&verifier);
    let mut batch = preamble();
    empty_gkr_and_batch_prefix(&mut batch, u32::MAX as usize);
    0usize.encode(&mut batch).unwrap(); // Forged empty round bodies would consume no bytes.
    let error = verifier
        .verify_bytes_with_public_values(&batch, &statement(), &traces(), policy)
        .expect_err("key-aware decoder must refuse the loop bound before iterating");
    assert!(matches!(
        error, PqVerifyError::Input(PqProofInputError::Decode(ref e))
            if e.to_string().contains("batch sumcheck_round_polys length")
    ));

    let mut whir = preamble();
    empty_gkr_and_batch_prefix(&mut whir, 0);
    0usize.encode(&mut whir).unwrap(); // Stacking univariate coefficients.
    0usize.encode(&mut whir).unwrap(); // Stacking sumcheck rounds.
    0usize.encode(&mut whir).unwrap(); // Stacking opening groups.
    SC::encode_base_field(&F::ZERO, &mut whir).unwrap();
    0usize.encode(&mut whir).unwrap(); // WHIR sumcheck rounds -> folding factor zero.
    0usize.encode(&mut whir).unwrap(); // Codeword commits -> one encoded WHIR round.
    SC::encode_base_field(&F::ZERO, &mut whir).unwrap(); // One query PoW witness.
    (u32::MAX as usize).encode(&mut whir).unwrap(); // Huge number of empty commit groups.
    0usize.encode(&mut whir).unwrap(); // Zero queries, hence no following encoded group values.
    let error = verifier
        .verify_bytes_with_public_values(&whir, &statement(), &traces(), policy)
        .expect_err("empty vectors cannot bypass the VK-wide collection bounds");
    assert!(matches!(
        error, PqVerifyError::Input(PqProofInputError::Decode(ref e))
            if e.to_string().contains("WHIR num_commits")
    ));
}

//! z0 fork, feature `pq128`: the shared backend test suite over the PQ root configuration
//! `Pq128RootConfig` (BabyBear^10 = BabyBear[X]/(X^10 - 11), SHA3-512 Merkle hash, SHAKE256
//! Fiat-Shamir transcript). The test bodies are the
//! upstream ones (`body.rs`); only the configuration-specific names below differ. Test parameters
//! are the upstream small test parameters (functional coverage, not the PQ security presets).
#![allow(clippy::all)]

use std::sync::Arc;

use itertools::Itertools;
use openvm_stark_backend::{
    any_air_arc_vec,
    keygen::types::LinearConstraint,
    poly_common::Squarable,
    prover::{
        poly::Ple, stacked_pcs::stacked_commit, whir::prove_whir_opening, AirProvingContext,
        ColMajorMatrix, CpuColMajorBackend, DeviceDataTransporter, DeviceMultiStarkProvingKey,
        MatrixDimensions, ProvingContext,
    },
    test_utils::{
        default_test_params_small,
        dummy_airs::{
            fib_air::air::FibonacciAir,
            fib_selector_air::air::FibonacciSelectorAir,
            interaction::dummy_interaction_air::{
                DummyInteractionAir, DummyInteractionChip, DummyInteractionData,
            },
        },
        prove_up_to_batch_constraints, test_system_params_small, test_whir_config_small,
        CachedFixture11, FibFixture, InteractionsFixture11, MixtureFixture,
        PreprocessedAndCachedFixture, PreprocessedFibFixture, SelfInteractionFixture, TestFixture,
    },
    utils::disable_debug_builder,
    verifier::{
        batch_constraints::verify_zerocheck_and_logup,
        fractional_sumcheck_gkr::{verify_gkr, GkrVerificationError},
        proof_shape::verify_proof_shape,
        verify,
        whir::{binary_k_fold, verify_whir, VerifyWhirError},
    },
    AirRef, FiatShamirTranscript, StarkEngine, StarkProtocolConfig, SystemParams,
    WhirConfig, WhirParams, WhirProximityStrategy, WhirRoundConfig,
};
use openvm_stark_sdk::{
    config::{
        log_up_params::log_up_security_params_baby_bear_100_bits,
        pq::{
            Ef10 as EF, Pq128RootConfig as BabyBearPoseidon2Config, PqRefEngine,
            Shake256Transcript, F,
        },
    },
    utils::{setup_tracing, setup_tracing_with_log_level},
};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_util::log2_strict_usize;
use rand::{rngs::StdRng, Rng, SeedableRng};
use tracing::{debug, Level};

pub type SC = BabyBearPoseidon2Config;
type WhirRefEngine = PqRefEngine<SC>;

fn default_duplex_sponge() -> Shake256Transcript {
    Shake256Transcript::new()
}

/// The upstream WHIR tests record the prover transcript and replay it in a validating sponge. The
/// SHAKE256 transcript has no permutation log, so here the "recorder" is the transcript itself and
/// the "validator" is a fresh transcript: verification re-derives every challenge independently.
#[derive(Clone, Debug, Default)]
struct ShakeRecorder(Shake256Transcript);

impl ShakeRecorder {
    fn into_log(self) {}
}

impl FiatShamirTranscript<SC> for ShakeRecorder {
    fn observe(&mut self, value: F) {
        FiatShamirTranscript::<SC>::observe(&mut self.0, value)
    }
    fn sample(&mut self) -> F {
        FiatShamirTranscript::<SC>::sample(&mut self.0)
    }
    fn observe_commit(&mut self, digest: <SC as StarkProtocolConfig>::Digest) {
        FiatShamirTranscript::<SC>::observe_commit(&mut self.0, digest)
    }
}

fn default_duplex_sponge_recorder() -> ShakeRecorder {
    ShakeRecorder::default()
}

struct DuplexSpongeValidator;

impl DuplexSpongeValidator {
    fn new(_perm: (), _log: ()) -> Shake256Transcript {
        Shake256Transcript::new()
    }
}

fn poseidon2_perm() -> &'static () {
    &()
}

include!("body.rs");

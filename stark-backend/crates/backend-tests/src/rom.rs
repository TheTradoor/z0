//! z0 fork, feature `pq128`: the shared backend test suite over the classical-ROM alternative
//! `Rom128InnerConfig` (BabyBear^6 = BabyBear[X]/(X^6 - 22), Poseidon2-BabyBear-24 Merkle hash and
//! duplex-sponge transcript, rate 8 / capacity 16, 16-element digests). The test bodies are the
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
    TranscriptHistory, WhirConfig, WhirParams, WhirProximityStrategy, WhirRoundConfig,
};
use openvm_stark_sdk::{
    config::{
        log_up_params::log_up_security_params_baby_bear_100_bits,
        pq::{
            p24_perm, Ef6 as EF, P24DuplexSponge as DuplexSponge,
            P24DuplexSpongeRecorder, P24DuplexSpongeValidator as DuplexSpongeValidator,
            Perm24, Rom128InnerConfig as BabyBearPoseidon2Config, PqRefEngine, F,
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

fn default_duplex_sponge() -> DuplexSponge {
    DuplexSponge::from(p24_perm())
}

fn default_duplex_sponge_recorder() -> P24DuplexSpongeRecorder {
    P24DuplexSpongeRecorder::from(p24_perm())
}

fn poseidon2_perm() -> &'static Perm24 {
    static PERM: std::sync::OnceLock<Perm24> = std::sync::OnceLock::new();
    PERM.get_or_init(p24_perm)
}

include!("body.rs");

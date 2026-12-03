//! Shared test suite for STARK backend implementations.
//!
//! This crate provides generic test functions that can be used to verify any
//! [`StarkEngine`] implementation against the `BabyBearPoseidon2` configuration.
//!
//! # Usage
//!
//! The easiest way to use this crate is via the [`backend_test_suite!`] macro,
//! which generates the complete shared test suite with a single invocation:
//!
//! ```ignore
//! openvm_backend_tests::backend_test_suite!(MyEngine);
//! ```
//!
//! Individual test functions can also be called directly for custom wrappers:
//!
//! ```ignore
//! #[test]
//! fn test_proof_shape_verifier() {
//!     openvm_backend_tests::proof_shape_verifier::<MyEngine>().unwrap();
//! }
//! ```
//!
//! # Adding New Tests
//!
//! 1. Add a `pub fn` here (with `E: StarkEngine<SC = SC>` bound for engine-generic tests).
//! 2. Add the test to the [`backend_test_suite!`] macro.
//! 3. Each backend automatically picks it up on next build.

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
        baby_bear_poseidon2::{
            default_duplex_sponge, default_duplex_sponge_recorder, poseidon2_perm,
            BabyBearPoseidon2Config, BabyBearPoseidon2RefEngine, DuplexSponge,
            DuplexSpongeValidator, EF, F,
        },
        log_up_params::log_up_security_params_baby_bear_100_bits,
    },
    utils::{setup_tracing, setup_tracing_with_log_level},
};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_util::log2_strict_usize;
use rand::{rngs::StdRng, Rng, SeedableRng};
use tracing::{debug, Level};

pub type SC = BabyBearPoseidon2Config;
type WhirRefEngine = BabyBearPoseidon2RefEngine<DuplexSponge>;

include!("body.rs");

/// z0 fork: the upstream suite under a module path, so the suite macros can address either suite.
#[doc(hidden)]
pub mod default_suite {
    pub use super::*;
}

/// z0 fork, feature `pq128`: the same suite over the PQ inner configuration
/// (BabyBear^10, Poseidon2-BabyBear-24 with 16-element digests).
#[cfg(feature = "pq128")]
pub mod pq;
/// z0 fork, feature `pq128`: the suite over the PQ root configuration (BabyBear^10, SHA3-512
/// Merkle, SHAKE256 transcript).
#[cfg(feature = "pq128")]
pub mod pq_root;
/// z0 fork, feature `pq128`: the suite over the classical-ROM alternative (BabyBear^6,
/// Poseidon2-BabyBear-24).
#[cfg(feature = "pq128")]
pub mod rom;

// ===========================================================================
// Test suite macros
// ===========================================================================

/// Helper: generate `#[test]` functions for parameterized engine-generic tests.
///
/// Proc macro attributes like `#[test_case]` cannot be used inside
/// `macro_rules!` expansions — Rust's macro hygiene assigns different syntax
/// contexts to the generated tokens, causing the proc macro to emit wrapper
/// functions that fail to connect arguments to parameters. This helper
/// side-steps the issue by expanding each parameter set into its own `#[test]`
/// function via pure `macro_rules!`.
///
/// # Variants
///
/// ```ignore
/// // Function returning Result (calls .unwrap()):
/// __test_cases!($engine, fib_air_roundtrip, unwrap, {
///     test_fib_air_roundtrip(2, 10),
///     test_fib_air_roundtrip_small(2, 1),
/// });
///
/// // Function returning ():
/// __test_cases!($engine, single_preprocessed_trace_stark, {
///     test_single_preprocessed_trace_stark(10),
///     test_single_preprocessed_trace_stark_zero(0),
/// });
/// ```
#[doc(hidden)]
// Must export macro for $crate::__test_cases hygiene inside backend_test_suite!
#[macro_export]
macro_rules! __test_cases {
    // z0 fork: suite module selector (`default_suite` or `pq`).
    (@suite $m:ident, $engine:ty, $func:ident, unwrap, { $( $test_name:ident( $($arg:expr),* ) ),+ $(,)? }) => {
        $(
            #[test]
            fn $test_name() {
                $crate::$m::$func::<$engine>($($arg),*).unwrap();
            }
        )+
    };
    (@suite $m:ident, $engine:ty, $func:ident, { $( $test_name:ident( $($arg:expr),* ) ),+ $(,)? }) => {
        $(
            #[test]
            fn $test_name() {
                $crate::$m::$func::<$engine>($($arg),*);
            }
        )+
    };
    // Engine-generic, returns Result (call .unwrap())
    ($engine:ty, $func:ident, unwrap, { $( $test_name:ident( $($arg:expr),* ) ),+ $(,)? }) => {
        $(
            #[test]
            fn $test_name() {
                $crate::$func::<$engine>($($arg),*).unwrap();
            }
        )+
    };
    // Engine-generic, returns ()
    ($engine:ty, $func:ident, { $( $test_name:ident( $($arg:expr),* ) ),+ $(,)? }) => {
        $(
            #[test]
            fn $test_name() {
                $crate::$func::<$engine>($($arg),*);
            }
        )+
    };
}

/// Generate the complete shared backend test suite for the given engine type.
///
/// This macro expands to `#[test]` functions covering all engine-generic tests
/// plus WHIR PCS tests. Parameterized tests use the [`__test_cases!`] helper.
///
/// # Example
///
/// ```ignore
/// use openvm_stark_sdk::config::baby_bear_poseidon2::*;
///
/// type Engine = BabyBearPoseidon2RefEngine<DuplexSponge>;
/// openvm_backend_tests::backend_test_suite!(Engine);
/// ```
#[macro_export]
macro_rules! backend_test_suite {
    ($engine:ty) => {
        $crate::backend_test_suite!(@suite default_suite, $engine);
    };
    // z0 fork: `@suite pq` runs the same tests over the PQ configuration (feature `pq128`).
    (@suite $m:ident, $engine:ty) => {
        // === 1. Proof shape verification ===

        $crate::__test_cases!(@suite $m, $engine, proof_shape_verifier, unwrap, {
            test_proof_shape_verifier(),
        });

        $crate::__test_cases!(@suite $m, $engine, proof_shape_verifier_rng_system_params, unwrap, {
            test_proof_shape_verifier_rng_system_params(),
        });

        // === 2. Simple end-to-end ===

        $crate::__test_cases!(@suite $m, $engine, interactions_single_sender_receiver_happy, unwrap, {
            test_interactions_single_sender_receiver_happy(),
        });

        $crate::__test_cases!(@suite $m, $engine, single_cached_trace_stark, unwrap, {
            test_single_cached_trace_stark(),
        });

        $crate::__test_cases!(@suite $m, $engine, single_preprocessed_trace_stark, unwrap, {
            test_single_preprocessed_trace_stark(10),
            test_single_preprocessed_trace_stark_log_height_gt_l_skip(3),
            test_single_preprocessed_trace_stark_log_height_eq_l_skip(2),
            test_single_preprocessed_trace_stark_log_height_lt_l_skip(1),
            test_single_preprocessed_trace_stark_log_height_zero(0),
        });

        $crate::__test_cases!(@suite $m, $engine, multi_interaction_traces_stark, unwrap, {
            test_multi_interaction_traces_stark(10),
            test_multi_interaction_traces_stark_log_height_gt_l_skip(3),
            test_multi_interaction_traces_stark_log_height_eq_l_skip(2),
            test_multi_interaction_traces_stark_log_height_lt_l_skip(1),
            test_multi_interaction_traces_stark_log_height_zero(0),
        });

        $crate::__test_cases!(@suite $m, $engine, mixture_traces_stark, unwrap, {
            test_mixture_traces_stark(10),
            test_mixture_traces_stark_log_height_gt_l_skip(3),
            test_mixture_traces_stark_log_height_eq_l_skip(2),
            test_mixture_traces_stark_log_height_lt_l_skip(1),
            test_mixture_traces_stark_log_height_zero(0),
        });

        $crate::__test_cases!(@suite $m, $engine, matrix_stacking_overflow, unwrap, {
            test_matrix_stacking_overflow(),
        });

        // === 3. Roundtrip tests ===

        $crate::__test_cases!(@suite $m, $engine, fib_air_roundtrip, unwrap, {
            test_fib_air_roundtrip(2, 10),
            test_fib_air_roundtrip_log_trace_degree_1_lt_l_skip_2(2, 1),
            test_fib_air_roundtrip_log_trace_degree_0_lt_l_skip_2(2, 0),
            test_fib_air_roundtrip_log_trace_degree_2_lt_l_skip_3(3, 2),
            test_fib_air_roundtrip_large_l_skip(6, 10),
        });

        $crate::__test_cases!(@suite $m, $engine, dummy_interactions_roundtrip, unwrap, {
            test_dummy_interactions_roundtrip_2_8_3(2, 8, 3),
            test_dummy_interactions_roundtrip_5_5_4(5, 5, 4),
        });

        $crate::__test_cases!(@suite $m, $engine, cached_trace_roundtrip, unwrap, {
            test_cached_trace_roundtrip_2_8_3(2, 8, 3),
            test_cached_trace_roundtrip_5_5_4(5, 5, 4),
            test_cached_trace_roundtrip_5_8_3(5, 8, 3),
            test_cached_trace_roundtrip_6_7_3(6, 7, 3),
        });

        $crate::__test_cases!(@suite $m, $engine, preprocessed_trace_roundtrip, unwrap, {
            test_preprocessed_trace_roundtrip_2_8_3(2, 8, 3),
            test_preprocessed_trace_roundtrip_5_5_4(5, 5, 4),
        });

        $crate::__test_cases!(@suite $m, $engine, preprocessed_and_cached_trace_roundtrip, unwrap, {
            test_preprocessed_and_cached_trace_roundtrip_2_8_3_1(2, 8, 3, 1),
            test_preprocessed_and_cached_trace_roundtrip_2_8_3_2(2, 8, 3, 2),
            test_preprocessed_and_cached_trace_roundtrip_2_8_3_3(2, 8, 3, 3),
            test_preprocessed_and_cached_trace_roundtrip_5_5_4_1(5, 5, 4, 1),
            test_preprocessed_and_cached_trace_roundtrip_5_5_4_2(5, 5, 4, 2),
            test_preprocessed_and_cached_trace_roundtrip_5_5_4_3(5, 5, 4, 3),
        });

        // === 4. Pipeline decomposition ===

        $crate::__test_cases!(@suite $m, $engine, batch_sumcheck_zero_interactions, unwrap, {
            test_batch_sumcheck_zero_interactions(4),
            test_batch_sumcheck_zero_interactions_log_height_eq_l_skip(2),
            test_batch_sumcheck_zero_interactions_log_height_lt_l_skip(1),
            test_batch_sumcheck_zero_interactions_log_height_zero(0),
        });

        $crate::__test_cases!(@suite $m, $engine, batch_sumcheck_zero_interactions_malleable_q0, unwrap, {
            test_batch_sumcheck_zero_interactions_malleable_q0(),
        });

        $crate::__test_cases!(@suite $m, $engine, gkr_verify_zero_interactions, unwrap, {
            test_gkr_verify_zero_interactions(),
        });

        $crate::__test_cases!(@suite $m, $engine, batch_constraints_with_interactions, unwrap, {
            test_batch_constraints_with_interactions(),
        });

        // === 5. Custom context construction ===

        $crate::__test_cases!(@suite $m, $engine, single_fib_and_dummy_trace_stark, unwrap, {
            test_single_fib_and_dummy_trace_stark(3),
            test_single_fib_and_dummy_trace_stark_log_height_eq_l_skip(2),
            test_single_fib_and_dummy_trace_stark_log_height_lt_l_skip(1),
            test_single_fib_and_dummy_trace_stark_log_height_zero(0),
        });

        // === 6. Interaction tests ===

        $crate::__test_cases!(@suite $m, $engine, optional_air, unwrap, {
            test_optional_air(),
        });

        $crate::__test_cases!(@suite $m, $engine, vkey_methods, {
            test_vkey_methods(),
        });

        $crate::__test_cases!(@suite $m, $engine, interaction_trace_height_constraints, {
            test_interaction_trace_height_constraints(),
        });

        $crate::__test_cases!(@suite $m, $engine, trace_height_constraints_implied_removal, {
            test_trace_height_constraints_implied_removal(),
        });

        $crate::__test_cases!(@suite $m, $engine, interaction_multi_rows_neg, {
            test_interaction_multi_rows_neg(),
        });

        $crate::__test_cases!(@suite $m, $engine, interaction_all_zero_sender, unwrap, {
            test_interaction_all_zero_sender(),
        });

        $crate::__test_cases!(@suite $m, $engine, interaction_multi_senders, unwrap, {
            test_interaction_multi_senders(),
        });

        $crate::__test_cases!(@suite $m, $engine, interaction_multi_senders_neg, {
            test_interaction_multi_senders_neg(),
        });

        $crate::__test_cases!(@suite $m, $engine, interaction_multi_sender_receiver, unwrap, {
            test_interaction_multi_sender_receiver(),
        });

        $crate::__test_cases!(@suite $m, $engine, interaction_cached_trace_neg, {
            test_interaction_cached_trace_neg(),
        });

        // === 7. WHIR PCS tests (not engine-generic, plain wrappers) ===

        #[test]
        fn test_fold_single() {
            $crate::$m::fold_single();
        }

        #[test]
        fn test_fold_double() {
            $crate::$m::fold_double();
        }

        #[test]
        fn test_whir_single_fib_0_1_1_0() {
            $crate::$m::whir_single_fib(0, 1, 1, 0).unwrap();
        }

        #[test]
        fn test_whir_single_fib_2_1_1_2() {
            $crate::$m::whir_single_fib(2, 1, 1, 2).unwrap();
        }

        #[test]
        fn test_whir_single_fib_2_1_2_0() {
            $crate::$m::whir_single_fib(2, 1, 2, 0).unwrap();
        }

        #[test]
        fn test_whir_single_fib_2_1_3_1() {
            $crate::$m::whir_single_fib(2, 1, 3, 1).unwrap();
        }

        #[test]
        fn test_whir_single_fib_2_1_4_0() {
            $crate::$m::whir_single_fib(2, 1, 4, 0).unwrap();
        }

        #[test]
        fn test_whir_single_fib_2_2_4_0() {
            $crate::$m::whir_single_fib(2, 2, 4, 0).unwrap();
        }

        #[test]
        fn test_whir_multiple_commitments() {
            $crate::$m::whir_multiple_commitments().unwrap();
        }

        #[test]
        fn test_whir_multiple_commitments_negative() {
            $crate::$m::whir_multiple_commitments_negative();
        }
    };
}

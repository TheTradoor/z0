//! z0 fork: hiding Merkle tests on the optimized CPU engine.
#![cfg(feature = "hiding-merkle")]

type Engine = openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2CpuEngine;

include!("../../stark-backend/tests/shared/hiding_merkle_common.rs");

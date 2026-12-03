//! z0 fork: hiding Merkle tests on the reference engine.
#![cfg(feature = "hiding-merkle")]

type Engine = openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2RefEngine<
    openvm_stark_sdk::config::baby_bear_poseidon2::DuplexSponge,
>;

include!("shared/hiding_merkle_common.rs");

use openvm_stark_backend::p3_challenger::DuplexChallenger;
use p3_baby_bear::Poseidon2BabyBear;

#[cfg(not(feature = "pq128"))]
mod imp {
    use super::*;

    pub const WIDTH: usize = 16;
    pub const RATE: usize = 8;

    pub use openvm_stark_sdk::config::baby_bear_poseidon2::{
        BabyBearPoseidon2Config, Digest, CHUNK, DIGEST_SIZE, D_EF, EF, F,
    };
    pub type SC = BabyBearPoseidon2Config;
    pub type Challenger = DuplexChallenger<F, Poseidon2BabyBear<WIDTH>, WIDTH, RATE>;
}

/// z0 fork, GPU PQ (feature `pq128`): the whole CUDA backend is compiled for the PQ inner
/// configuration `Pq128InnerConfig`: `EF` = BabyBear^10, Poseidon2-BabyBear-24 (rate 8,
/// capacity 16) transcript and Merkle hash with 16-element digests.
#[cfg(feature = "pq128")]
mod imp {
    use super::*;

    pub const WIDTH: usize = openvm_stark_sdk::config::pq::P24_WIDTH;
    pub const RATE: usize = openvm_stark_sdk::config::pq::P24_RATE;
    /// Sponge rate (elements absorbed per permutation), as in the default configuration.
    pub const CHUNK: usize = RATE;
    pub const DIGEST_SIZE: usize = openvm_stark_sdk::config::pq::P24_DIGEST_SIZE;
    pub const D_EF: usize = 10;

    pub use openvm_stark_sdk::config::pq::{Ef10 as EF, Pq128InnerConfig, F};
    pub type Digest = openvm_stark_sdk::config::pq::P24Digest;
    pub type SC = Pq128InnerConfig;
    pub type Challenger = DuplexChallenger<F, Poseidon2BabyBear<WIDTH>, WIDTH, RATE>;

    const _: () = assert!(DIGEST_SIZE == 16 && WIDTH == 24 && RATE == 8);
    const _: () = assert!(std::mem::size_of::<EF>() == D_EF * std::mem::size_of::<F>());
}

pub use imp::*;

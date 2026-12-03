//! z0 fork, ZK milestone 2: the shared engine test suite over the PQ configurations on the
//! reference engine. Run with `--features pq128,openvm-backend-tests/pq128`.
#![cfg(feature = "pq128")]

use openvm_stark_sdk::config::pq::{Pq128InnerConfig, Pq128RootConfig, PqRefEngine, Rom128InnerConfig};

mod inner_babybear10_poseidon2_24 {
    use super::*;
    type Engine = PqRefEngine<Pq128InnerConfig>;
    openvm_backend_tests::backend_test_suite!(@suite pq, Engine);
}

mod root_babybear10_sha3 {
    use super::*;
    type Engine = PqRefEngine<Pq128RootConfig>;
    openvm_backend_tests::backend_test_suite!(@suite pq_root, Engine);
}

mod rom_babybear6_poseidon2_24 {
    use super::*;
    type Engine = PqRefEngine<Rom128InnerConfig>;
    openvm_backend_tests::backend_test_suite!(@suite rom, Engine);
}

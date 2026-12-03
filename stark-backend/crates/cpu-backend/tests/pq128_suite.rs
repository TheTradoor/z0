//! z0 fork, ZK milestone 2: the shared engine test suite over the PQ configurations on the
//! optimized CPU engine. Run with `--features pq128,openvm-backend-tests/pq128`.
#![cfg(feature = "pq128")]

use openvm_stark_sdk::config::pq::{Pq128InnerConfig, Pq128RootConfig, PqCpuEngine, Rom128InnerConfig};

mod inner_babybear10_poseidon2_24 {
    use super::*;
    type Engine = PqCpuEngine<Pq128InnerConfig>;
    openvm_backend_tests::backend_test_suite!(@suite pq, Engine);
}

mod root_babybear10_sha3 {
    use super::*;
    type Engine = PqCpuEngine<Pq128RootConfig>;
    openvm_backend_tests::backend_test_suite!(@suite pq_root, Engine);
}

mod rom_babybear6_poseidon2_24 {
    use super::*;
    type Engine = PqCpuEngine<Rom128InnerConfig>;
    openvm_backend_tests::backend_test_suite!(@suite rom, Engine);
}

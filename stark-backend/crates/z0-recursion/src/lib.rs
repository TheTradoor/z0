//! z0 fork, M5: the recursion / aggregation root circuit (plan `docs/zk-engine-plan.md` 13.14).
//!
//! The root proves "these app proofs verify under the pinned app verifying keys" by running the
//! SWIRL verifier for BabyBear^10 / Poseidon2-24 inside AIRs. One node circuit serves both uses:
//! a tree of one leaf (one root per transaction) and a block aggregation tree (13.14).
//!
//! The circuit is built for one proof shape, so everything that depends only on the shape (which
//! rows hash what, the transcript's operation sequence, path depths, round and query numbers) is
//! preprocessed; proof data is witness, and components exchange values over LogUp buses.
//!
//! Components so far (13.14 "Implementation order", step 1):
//! * [`poseidon2_24`]: the Poseidon2-BabyBear-24 sponge (leaf hashing and node compression of the
//!   inner Merkle trees), equal to the native `hasher_p24::P24Sponge`.
//! * [`ef10`]: BabyBear^10 arithmetic (multiplication modulo `X^10 - 11`; division and inversion
//!   by witness) as constraint helpers, and the mul-add AIR.
//! * [`transcript`]: the duplex-sponge Fiat-Shamir transcript, equal to the native
//!   `P24DuplexSponge`; every observed and sampled value is offered on a lookup bus.
//! * [`merkle`]: Merkle path verification, equal to the native `merkle_verify`.
//! * [`whir`]: the WHIR transcript layout, a replay of the native `verify_whir` (the witness
//!   generator) and the AIRs of its round logic.
//! * [`whir_final`]: the final WHIR check (coefficient table, Horner evaluations, per-point `eq`
//!   terms, the multilinear evaluation).
//! * [`whir_hash`]: the hashing side of WHIR (leaf hashes of the opened rows and values, coset
//!   compression, binding of the Merkle paths to the query indices and commitments).
//! * [`stack`], [`stack_final`]: the stacked reduction (transcript layout, the batching of the
//!   column opening claims with `lambda`, the univariate round, the sumcheck rounds through
//!   `whir::WhirSumcheckAir`, and the final sum as a generated program).
//! * [`gkr`]: the GKR verifier of the LogUp fractional sumcheck.
//! * [`batch`], [`batch_final`]: batch constraints (per-trace terms, univariate round, sumcheck
//!   rounds, and the final evaluation of the app AIRs constraints and interactions as a program
//!   generated from the verifying key).
//! * [`program`]: straight-line arithmetic programs over BabyBear^10 and the AIR proving them.
//!
//! Together these are the whole native verifier of a proof without the ZK layer, bound to one
//! transcript (`tests/verifier_circuit.rs`). Not yet: binding the transcript preamble (vk hash,
//! commitments, public values) to public inputs, the ZK layer of the app proof, then the leaf,
//! internal and SHA3 root nodes and the batch format.

pub mod batch;
pub mod batch_final;
pub mod ef10;
pub mod gkr;
pub mod merkle;
pub mod poseidon2_24;
pub mod program;
pub mod stack;
pub mod stack_final;
pub mod transcript;
pub mod whir;
pub mod whir_final;
pub mod whir_hash;

pub use poseidon2_24::MAX_CONSTRAINT_DEGREE;

/// `params` with the constraint degree this crate needs: the proof system that proves the circuit
/// must allow [`MAX_CONSTRAINT_DEGREE`] (the Poseidon2 S-box as one constraint).
pub fn circuit_params(mut params: openvm_stark_backend::SystemParams) -> openvm_stark_backend::SystemParams {
    params.max_constraint_degree = params.max_constraint_degree.max(MAX_CONSTRAINT_DEGREE);
    params
}

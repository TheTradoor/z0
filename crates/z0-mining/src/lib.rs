//! Consensus rules of the z0 header chain.
//!
//! A z0 block is sealed by one of the network's proof families: SHA256d or Scrypt merged mining
//! ([`auxpow`]: a Namecoin-format AuxPoW over a parent coinbase) or Quantus-compatible QPoW
//! (crate `z0-qpow`). This crate checks seals and every rule that needs no ledger, and drives fork
//! choice over `z0-ledger`.
//!
//! * [`header`]: the fixed child header and the body root that binds the body to it.
//! * [`headers`]: rules without a body: version, family, height, time, expected target, proof of
//!   work and fork-choice score.
//! * [`work`]: the integer ASERT schedule per family, the median-time and future-time rules,
//!   minimum family spacing and block weight.
//! * [`chain`]: [`Chain`], the header chain over the ledger; [`Chain::submit`] validates a block.
//! * [`anchor`], [`relay`], [`registry`], [`governance`]: parent anchoring
//!   (docs/parent-anchoring.md): relayed parent headers, the approved anchor chains and signed
//!   registry updates.
//! * [`treasury`]: the external-revenue rule for parent-chain rewards.
//! * [`parents`], [`btc`], [`dgb`], [`addr`]: parent-chain profiles, strict parsers for parent
//!   blocks, DigiByte's algorithms and address decoding for treasury entries.
//! * [`big`]: exact 320-bit arithmetic for targets and cumulative work. [`miner`]: a reference CPU
//!   miner for tests.
//!
//! Targets, work and time are integers; arithmetic that could overflow is checked.

pub mod addr;
pub mod anchor;
pub mod auxpow;
pub mod big;
pub mod btc;
pub mod chain;
pub mod dgb;
pub mod header;
pub mod headers;
pub mod miner;
pub mod parents;
pub mod registry;
pub mod relay;
pub mod governance;
pub mod treasury;
pub mod work;

pub use anchor::{AnchorError, AnchorProof, AnchorSection, BlockSeal};
pub use auxpow::{AuxPow, AuxPowError};
pub use big::U320;
pub use chain::{Chain, ChainError, LaneState, Reorg, Seal, Submitted};
pub use header::{body_root, ChildHeader};
pub use work::{
    active_families, asert, block_weight, expected_target, family_spacing_at, reference_time, work, FamilyParams, FamilyState, WorkParams, ACTIVE_SPACINGS,
};

#[cfg(test)]
mod tests;

//! z0 mining: merged-mining proofs (AuxPoW, QPoW), the integer ASERT work policy, timestamp
//! rules, cumulative work and fork choice on top of `z0-ledger`.

pub mod addr;
pub mod anchor;
pub mod auxpow;
pub mod big;
pub mod chain;
pub mod dgb;
pub mod header;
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
pub use chain::{Chain, ChainError, Seal, Submitted};
pub use header::{body_root, ChildHeader};
pub use work::{
    active_families, asert, chain_score, expected_target, family_spacing_at, work, FamilyParams, FamilyState, WorkParams, ACTIVE_WINDOW,
};

#[cfg(test)]
mod tests;

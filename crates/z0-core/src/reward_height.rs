//! Reward maturity arithmetic over plain heights.
//!
//! Nothing here authenticates a reward's origin or class. The results can reveal a private
//! note's origin height, so keep them out of public RPC and logs.

use core::fmt;

pub(crate) const REWARD_MATURITY_BLOCKS: u64 = 10_080;

/// Blocks left until a reward from `reward_origin` matures at the successor of
/// `parent_height` (checked arithmetic). Zero means the age is at least 10080 blocks.
pub fn unverified_reward_blocks_remaining(
    parent_height: u64,
    reward_origin: u64,
) -> Result<u64, RewardHeightError> {
    unverified_reward_blocks_remaining_with(parent_height, reward_origin, REWARD_MATURITY_BLOCKS)
}

/// As [`unverified_reward_blocks_remaining`] for a profile's maturity `maturity_blocks`
/// (`EmissionParams::reward_maturity_blocks`: 10080 on the dev, 20160 on main).
pub fn unverified_reward_blocks_remaining_with(
    parent_height: u64,
    reward_origin: u64,
    maturity_blocks: u64,
) -> Result<u64, RewardHeightError> {
    let candidate_height = parent_height
        .checked_add(1)
        .ok_or(RewardHeightError::HeightExhausted)?;
    let age = candidate_height
        .checked_sub(reward_origin)
        .ok_or(RewardHeightError::OriginAfterCandidate)?;
    if age < maturity_blocks {
        Ok(maturity_blocks - age)
    } else {
        Ok(0)
    }
}

/// Numeric failures without an embedded origin or parent height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RewardHeightError {
    HeightExhausted,
    OriginAfterCandidate,
}

impl fmt::Display for RewardHeightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HeightExhausted => "numeric parent height has no successor",
            Self::OriginAfterCandidate => "numeric reward origin exceeds the consuming height",
        })
    }
}

impl std::error::Error for RewardHeightError {}

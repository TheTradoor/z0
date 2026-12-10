use crate::{Amount, PERIOD_SUBSIDIES_ATOMIC};

pub const TICKER: &str = "Z0";
pub const ATOMIC_DECIMALS: u32 = 8;
pub const ATOMIC_UNITS_PER_Z0: u64 = 100_000_000;
pub const BLOCK_TARGET_SECONDS: u64 = 120;
pub const BLOCKS_PER_SUBSIDY_PERIOD: u64 = 21_900;
pub const SUBSIDY_PERIODS: u64 = 240;
pub const ISSUANCE_CAP_ATOMIC: u64 = 63_000_000 * ATOMIC_UNITS_PER_Z0;
pub const ISSUANCE_CAP: Amount = Amount::from_atomic(ISSUANCE_CAP_ATOMIC);
pub const LONG_TERM_SUBSIDY: Amount = Amount::from_atomic(50_000_000);
pub const FIRST_LONG_TERM_HEIGHT: u64 = SUBSIDY_PERIODS * BLOCKS_PER_SUBSIDY_PERIOD + 1;

/// The reward index is `height - 1`. Genesis has no reward index.
pub const fn reward_block_index(height: u64) -> Option<u64> {
    height.checked_sub(1)
}

/// Nominal subsidy before the issuance cap or unearned staking allocation.
///
/// Height zero is genesis and pays zero. For other heights, the period is
/// `floor((height - 1) / 21_900)`. Periods 0 through 239 use the frozen table
/// `floor(16 * 10^8 * 2^(-period/48))`. Subsequent periods use 50,000,000 atoms.
/// The table avoids platform-dependent floating point.
pub fn scheduled_subsidy(height: u64) -> Amount {
    match reward_block_index(height) {
        None => Amount::ZERO,
        Some(index) => {
            let period = index / BLOCKS_PER_SUBSIDY_PERIOD;
            if period < SUBSIDY_PERIODS {
                Amount::from_atomic(PERIOD_SUBSIDIES_ATOMIC[period as usize])
            } else {
                LONG_TERM_SUBSIDY
            }
        }
    }
}

/// The 60/30/10 split of a capped subsidy: miners, stakers, development.
/// Rounding remainders go to the miner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation {
    miner: Amount,
    staking_budget: Amount,
    development_maintenance: Amount,
}

impl Allocation {
    pub const fn miner(self) -> Amount {
        self.miner
    }

    pub const fn staking_budget(self) -> Amount {
        self.staking_budget
    }

    pub const fn development_maintenance(self) -> Amount {
        self.development_maintenance
    }
}

/// The split after the development share ends: staking 40% (floored), the miner the rest.
pub fn late_allocation(subsidy: Amount) -> Allocation {
    let atomic = u128::from(subsidy.atomic());
    let staking_budget = atomic * 4 / 10;
    Allocation {
        miner: Amount::from_atomic((atomic - staking_budget) as u64),
        staking_budget: Amount::from_atomic(staking_budget as u64),
        development_maintenance: Amount::ZERO,
    }
}

/// Floor the staking (30%) and development (10%) budgets; the miner gets the rest, including
/// every rounding atom.
pub fn planned_allocation(subsidy: Amount) -> Allocation {
    let atomic = u128::from(subsidy.atomic());
    let staking_budget = atomic * 3 / 10;
    let development_maintenance = atomic / 10;
    let miner = atomic - staking_budget - development_maintenance;
    Allocation {
        miner: Amount::from_atomic(miner as u64),
        staking_budget: Amount::from_atomic(staking_budget as u64),
        development_maintenance: Amount::from_atomic(development_maintenance as u64),
    }
}

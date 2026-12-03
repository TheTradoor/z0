use core::fmt;

use crate::params::DEV_PARAMS;
use crate::{planned_allocation, Allocation, Amount, AmountError, EmissionParams, ISSUANCE_CAP};

/// Validated monetary totals: everything ever issued and burned.
///
/// Invariants: `burned <= issued <= ISSUANCE_CAP` and `outstanding = issued - burned`. Burns
/// never restore issuance capacity. Callers must authenticate restored totals and apply each
/// block or burn exactly once on the right branch; this type only does the arithmetic.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SupplyState {
    cumulative_issued: Amount,
    cumulative_burned: Amount,
}

impl SupplyState {
    pub const fn genesis() -> Self {
        Self {
            cumulative_issued: Amount::ZERO,
            cumulative_burned: Amount::ZERO,
        }
    }

    /// Check monetary invariants when restoring accounting totals.
    pub fn new(
        cumulative_issued: Amount,
        cumulative_burned: Amount,
    ) -> Result<Self, AccountingError> {
        if cumulative_issued > ISSUANCE_CAP {
            return Err(AccountingError::IssuanceAboveCap {
                issued: cumulative_issued,
            });
        }
        if cumulative_burned > cumulative_issued {
            return Err(AccountingError::BurnExceedsIssued {
                issued: cumulative_issued,
                burned: cumulative_burned,
            });
        }
        Ok(Self {
            cumulative_issued,
            cumulative_burned,
        })
    }

    pub const fn cumulative_issued(self) -> Amount {
        self.cumulative_issued
    }

    pub const fn cumulative_burned(self) -> Amount {
        self.cumulative_burned
    }

    /// Total outstanding supply. A ledger's balances, including locked balances,
    /// must sum to this after all transaction conservation checks.
    pub const fn outstanding(self) -> Amount {
        // Construction and every mutation preserve burned <= issued.
        Amount::from_atomic(self.cumulative_issued.atomic() - self.cumulative_burned.atomic())
    }

    pub const fn remaining_issuance(self) -> Amount {
        // Construction and every mutation preserve issued <= ISSUANCE_CAP.
        Amount::from_atomic(ISSUANCE_CAP.atomic() - self.cumulative_issued.atomic())
    }

    /// Clip the nominal subsidy to remaining issuance capacity, then split it.
    ///
    /// Unearned stake can delay cap exhaustion. With one atom of remaining
    /// capacity, both floors are zero and the remainder belongs to the miner.
    pub fn block_budget(self, height: u64) -> BlockBudget {
        BlockBudget::clipped(height, self.remaining_issuance())
    }

    /// As [`Self::block_budget`] under the emission profile `params` (premine, founders' reward
    /// and base subsidy, clipped in that order to the remaining capacity).
    pub fn block_budget_for(self, params: &EmissionParams, height: u64) -> BlockBudget {
        BlockBudget::clipped_with(params, height, self.remaining_issuance())
    }

    /// Circulating supply: issued minus burned (the same as [`Self::outstanding`]).
    pub const fn circulating(self) -> Amount {
        self.outstanding()
    }

    /// Credit miner, development and earned staking for one block.
    ///
    /// `earned_staking` must lie in `0..=staking_budget`; unearned staking is never issued. The
    /// development share counts as issued immediately. Budgets are recomputed against the current
    /// totals, so an earlier quote cannot authorize extra minting. Errors leave the state unchanged.
    pub fn issue_block(
        &mut self,
        height: u64,
        earned_staking: Amount,
    ) -> Result<BlockIssuance, AccountingError> {
        let budget = self.block_budget(height);
        if earned_staking > budget.staking_budget() {
            return Err(AccountingError::StakeExceedsBudget {
                earned: earned_staking,
                budget: budget.staking_budget(),
            });
        }

        let actual_issued = budget
            .miner()
            .checked_add(budget.development_maintenance())?
            .checked_add(earned_staking)?;
        let unearned_staking = budget.staking_budget().checked_sub(earned_staking)?;
        let next = Self::new(
            self.cumulative_issued.checked_add(actual_issued)?,
            self.cumulative_burned,
        )?;
        let issuance = BlockIssuance {
            budget,
            earned_staking,
            unearned_staking,
            actual_issued,
        };
        *self = next;
        Ok(issuance)
    }

    /// Destroy authorized outstanding supply without restoring issuance capacity.
    ///
    /// The caller must establish ownership and transaction conservation. Errors
    /// leave the state unchanged. Zero is a valid burn with no state change.
    pub fn burn(&mut self, amount: Amount) -> Result<(), AccountingError> {
        if amount > self.outstanding() {
            return Err(AccountingError::InsufficientOutstanding {
                requested: amount,
                available: self.outstanding(),
            });
        }
        let next = Self::new(
            self.cumulative_issued,
            self.cumulative_burned.checked_add(amount)?,
        )?;
        *self = next;
        Ok(())
    }
}

/// An immutable accounting quote, not evidence that a reward was earned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockBudget {
    height: u64,
    scheduled: Amount,
    capped: Amount,
    allocation: Allocation,
    /// Each founder's output (emission v2; zero on the dev profile).
    founders: [Amount; 2],
    /// The genesis premine (emission v2, height 0 only; zero on the dev profile).
    premine: Amount,
}

impl BlockBudget {
    /// Clip the dev subsidy at `height` to `capacity`, then split it 60/30/10.
    pub(crate) fn clipped(height: u64, capacity: Amount) -> Self {
        Self::clipped_with(DEV_PARAMS, height, capacity)
    }

    /// Under `params`: the premine, then each founder's reward, then the base subsidy, each
    /// clipped to what is left of `capacity`; the base is split 60/30/10. On the dev profile
    /// the premine and founders are zero, so this is exactly the dev rule.
    pub(crate) fn clipped_with(params: &EmissionParams, height: u64, capacity: Amount) -> Self {
        let mut left = capacity;
        let mut take = |amount: Amount| {
            let paid = amount.min(left);
            left = Amount::from_atomic(left.atomic() - paid.atomic());
            paid
        };
        let premine = take(params.genesis_premine(height));
        let founder = params.founder_reward(height);
        let founders = [take(founder), take(founder)];
        let scheduled = params.base_subsidy(height);
        let capped = take(scheduled);
        Self {
            height,
            scheduled,
            capped,
            allocation: planned_allocation(capped),
            founders,
            premine,
        }
    }

    /// Each founder's output in this block (emission v2).
    pub const fn founders(self) -> [Amount; 2] {
        self.founders
    }

    /// The genesis premine issued by this block (emission v2, genesis only).
    pub const fn premine(self) -> Amount {
        self.premine
    }

    /// Everything the block issues at once: miner, development, founders and premine. The
    /// staking share is not included (it is a budget, issued only by claims).
    pub const fn coinbase_issued(self) -> Amount {
        Amount::from_atomic(
            self.allocation.miner().atomic()
                + self.allocation.development_maintenance().atomic()
                + self.founders[0].atomic()
                + self.founders[1].atomic()
                + self.premine.atomic(),
        )
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn scheduled(self) -> Amount {
        self.scheduled
    }

    pub const fn capped(self) -> Amount {
        self.capped
    }

    pub const fn miner(self) -> Amount {
        self.allocation.miner()
    }

    pub const fn staking_budget(self) -> Amount {
        self.allocation.staking_budget()
    }

    pub const fn development_maintenance(self) -> Amount {
        self.allocation.development_maintenance()
    }
}

/// The allocation actually credited by one successful issuance transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockIssuance {
    budget: BlockBudget,
    earned_staking: Amount,
    unearned_staking: Amount,
    actual_issued: Amount,
}

impl BlockIssuance {
    pub const fn budget(self) -> BlockBudget {
        self.budget
    }

    pub const fn miner(self) -> Amount {
        self.budget.miner()
    }

    /// Required development maintenance credit already included in actual issuance.
    pub const fn development_maintenance(self) -> Amount {
        self.budget.development_maintenance()
    }

    pub const fn earned_staking(self) -> Amount {
        self.earned_staking
    }

    pub const fn unearned_staking(self) -> Amount {
        self.unearned_staking
    }

    pub const fn actual_issued(self) -> Amount {
        self.actual_issued
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountingError {
    IssuanceAboveCap {
        issued: Amount,
    },
    BurnExceedsIssued {
        issued: Amount,
        burned: Amount,
    },
    StakeExceedsBudget {
        earned: Amount,
        budget: Amount,
    },
    InsufficientOutstanding {
        requested: Amount,
        available: Amount,
    },
    Amount(AmountError),
}

impl From<AmountError> for AccountingError {
    fn from(error: AmountError) -> Self {
        Self::Amount(error)
    }
}

impl fmt::Display for AccountingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IssuanceAboveCap { issued } => {
                write!(
                    f,
                    "cumulative issuance {issued} exceeds the Z0 issuance cap"
                )
            }
            Self::BurnExceedsIssued { issued, burned } => {
                write!(f, "cumulative burns {burned} exceed issuance {issued}")
            }
            Self::StakeExceedsBudget { earned, budget } => {
                write!(f, "earned staking amount {earned} exceeds budget {budget}")
            }
            Self::InsufficientOutstanding {
                requested,
                available,
            } => write!(
                f,
                "burn amount {requested} exceeds outstanding supply {available}"
            ),
            Self::Amount(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AccountingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Amount(error) => Some(error),
            _ => None,
        }
    }
}

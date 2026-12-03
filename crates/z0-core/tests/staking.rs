//! Invariants of the epoch staking accounting.

use z0_core::{
    last_claim_epoch, staking_epoch, AccountingError, Amount, EpochStakingBudget, EpochSupplyState,
    StakingError, SupplyState, ISSUANCE_CAP, STAKING_CLAIM_WINDOW_EPOCHS, STAKING_EPOCH_BLOCKS,
};

const L: u64 = STAKING_EPOCH_BLOCKS;

fn atoms(value: u64) -> Amount {
    Amount::from_atomic(value)
}

fn restore(state: &EpochSupplyState) -> EpochSupplyState {
    EpochSupplyState::new(
        state.cumulative_issued(),
        state.cumulative_burned(),
        state.current_epoch(),
        &state.open_epochs().collect::<Vec<_>>(),
    )
    .unwrap()
}

/// Deterministic xorshift so the test needs no dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
}

#[test]
fn parameters_are_the_approved_ones() {
    assert_eq!(STAKING_EPOCH_BLOCKS, 1440);
    assert_eq!(STAKING_CLAIM_WINDOW_EPOCHS, 1);
    // K <= U (7 epochs = 10080 blocks) is a compile-time assertion in src/staking.rs.
    assert_eq!(staking_epoch(0), 0);
    assert_eq!(staking_epoch(1439), 0);
    assert_eq!(staking_epoch(1440), 1);
    assert_eq!(staking_epoch(21_900), 15);
    assert_eq!(staking_epoch(21_901), 15);
    assert_eq!(last_claim_epoch(4), Some(5));
    assert_eq!(last_claim_epoch(u64::MAX), None);
}

/// Random block/claim histories, from genesis and from near the cap. After every step:
/// issued + reserved <= cap; claims(e) <= B_e; every staking budget atom is exactly one of
/// claimed, expired or still reserved (so expired budget is never issued); issued equals
/// miner + development + claims; and the state restores to itself.
#[test]
fn random_histories_keep_every_invariant() {
    for (seed, start_issued, start_height) in [
        (1u64, 0u64, 0u64),
        (2, 0, 20_000),
        (3, ISSUANCE_CAP.atomic() - 50_000_000_000, 5_300_000),
        (4, ISSUANCE_CAP.atomic() - 9_999, 6_000_000),
        (5, ISSUANCE_CAP.atomic() - 3, 7_000_000),
    ] {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let mut state = EpochSupplyState::new(
            atoms(start_issued),
            Amount::ZERO,
            staking_epoch(start_height),
            &[],
        )
        .unwrap();
        let (mut coinbase, mut claims, mut budgets, mut expired) = (0u64, 0u64, 0u64, 0u64);
        let mut claimed_by_epoch = std::collections::BTreeMap::<u64, u64>::new();
        let mut budget_by_epoch = std::collections::BTreeMap::<u64, u64>::new();
        let mut height = start_height;
        for _ in 0..6_000 {
            if rng.below(4) == 0 {
                // Claim a random fraction (sometimes too much) of a random nearby epoch.
                let epoch = state.current_epoch().saturating_sub(rng.below(3));
                let claimable = state.claimable(epoch).atomic();
                let amount = match rng.below(4) {
                    0 => claimable + 1,
                    1 => claimable,
                    _ => rng.below(claimable + 1),
                };
                let before = state;
                match state.issue_staking_claim(epoch, atoms(amount)) {
                    Ok(claim) => {
                        assert!(amount > 0 && amount <= claimable);
                        assert_eq!(claim.remaining().atomic(), claimable - amount);
                        claims += amount;
                        *claimed_by_epoch.entry(epoch).or_default() += amount;
                    }
                    Err(_) => {
                        assert!(amount == 0 || amount > claimable);
                        assert_eq!(state, before);
                    }
                }
            } else {
                let span = if rng.below(50) == 0 { 3 * L } else { 200 };
                height += 1 + rng.below(span);
                let receipt = state.issue_block(height, Amount::ZERO).unwrap();
                coinbase += receipt.actual_issued().atomic();
                budgets += receipt.staking_budget().atomic();
                expired += receipt.expired_staking().atomic();
                *budget_by_epoch.entry(receipt.epoch()).or_default() +=
                    receipt.staking_budget().atomic();
            }
            let issued = state.cumulative_issued().atomic();
            let reserved = state.reserved_staking().atomic();
            assert!(issued + reserved <= ISSUANCE_CAP.atomic());
            assert_eq!(issued, start_issued + coinbase + claims);
            assert_eq!(budgets, claims + expired + reserved);
            for (epoch, claimed) in &claimed_by_epoch {
                assert!(claimed <= &budget_by_epoch[epoch]);
            }
            for record in state.open_epochs() {
                assert_eq!(
                    record.budget().atomic(),
                    budget_by_epoch.get(&record.epoch()).copied().unwrap_or(0)
                );
                assert_eq!(
                    record.claimed().atomic(),
                    claimed_by_epoch.get(&record.epoch()).copied().unwrap_or(0)
                );
            }
            assert_eq!(restore(&state), state);
        }
    }
}

#[test]
fn every_claim_arriving_never_exceeds_the_cap() {
    // Claim everything as soon as possible, from close to the cap, until nothing is left.
    let mut state = EpochSupplyState::new(
        atoms(ISSUANCE_CAP.atomic() - 1_000_003),
        Amount::ZERO,
        5000,
        &[],
    )
    .unwrap();
    let mut height = 5001 * L;
    while state.cumulative_issued() < ISSUANCE_CAP && height < 5100 * L {
        state.issue_block(height, Amount::ZERO).unwrap();
        let previous = state.current_epoch() - 1;
        let claimable = state.claimable(previous);
        if claimable > Amount::ZERO {
            state.issue_staking_claim(previous, claimable).unwrap();
        }
        assert!(state.cumulative_issued() <= ISSUANCE_CAP);
        height += 1;
    }
    // With full claims nothing expires, so the cap is reached exactly.
    for _ in 0..2 * L {
        state.issue_block(height, Amount::ZERO).unwrap();
        let previous = state.current_epoch() - 1;
        let claimable = state.claimable(previous);
        if claimable > Amount::ZERO {
            state.issue_staking_claim(previous, claimable).unwrap();
        }
        height += 1;
    }
    assert_eq!(state.cumulative_issued(), ISSUANCE_CAP);
    assert_eq!(state.reserved_staking(), Amount::ZERO);
    let receipt = state.issue_block(height, Amount::ZERO).unwrap();
    assert_eq!(receipt.budget().capped(), Amount::ZERO);
}

#[test]
fn expired_budget_is_never_issued() {
    let mut state = EpochSupplyState::genesis();
    for height in 0..L {
        state.issue_block(height, Amount::ZERO).unwrap();
    }
    let b0 = state.epoch_budget(0).unwrap().budget();
    assert_eq!(b0, atoms(1439 * 480_000_000));
    state.issue_block(L, Amount::ZERO).unwrap();
    state.issue_staking_claim(0, atoms(5)).unwrap();
    let issued = state.cumulative_issued();
    let receipt = state.issue_block(2 * L, Amount::ZERO).unwrap();
    assert_eq!(receipt.expired_staking().atomic(), b0.atomic() - 5);
    // Only the new block's coinbase was issued; the discarded budget was not.
    assert_eq!(
        state.cumulative_issued().atomic(),
        issued.atomic() + receipt.actual_issued().atomic()
    );
    assert_eq!(state.epoch_budget(0), None);
    assert_eq!(state.claimable(0), Amount::ZERO);
    assert!(matches!(
        state.issue_staking_claim(0, atoms(1)),
        Err(StakingError::ClaimWindowClosed {
            epoch: 0,
            current: 2
        })
    ));
}

#[test]
fn coinbase_staking_and_epoch_regression_are_refused_without_change() {
    let mut state = EpochSupplyState::genesis();
    state.issue_block(1, Amount::ZERO).unwrap();
    let before = state;
    assert!(matches!(
        state.issue_block(2, atoms(1)),
        Err(StakingError::CoinbaseStakingRefused { .. })
    ));
    state.issue_block(3 * L, Amount::ZERO).unwrap();
    let before_regression = state;
    assert!(matches!(
        state.issue_block(3 * L - 1, Amount::ZERO),
        Err(StakingError::EpochRegression {
            current: 3,
            requested: 2
        })
    ));
    assert!(state.block_budget(L).is_err());
    assert_eq!(state, before_regression);
    assert_ne!(state, before);
}

#[test]
fn restore_refuses_inconsistent_counters() {
    let ok = |e, b, c| EpochStakingBudget::new(e, atoms(b), atoms(c)).unwrap();
    assert!(matches!(
        EpochStakingBudget::new(1, atoms(5), atoms(6)),
        Err(StakingError::ClaimExceedsBudget { .. })
    ));
    let new = |issued, epoch, open: &[EpochStakingBudget]| {
        EpochSupplyState::new(atoms(issued), Amount::ZERO, epoch, open)
    };
    assert!(matches!(
        new(0, 5, &[ok(3, 1, 0)]),
        Err(StakingError::EpochOutsideWindow { .. })
    ));
    assert!(matches!(
        new(0, 5, &[ok(6, 1, 0)]),
        Err(StakingError::EpochOutsideWindow { .. })
    ));
    assert!(matches!(
        new(0, 5, &[ok(4, 1, 0), ok(4, 1, 0)]),
        Err(StakingError::DuplicateEpoch { epoch: 4 })
    ));
    assert!(matches!(
        new(0, 5, &[ok(5, 2, 1)]),
        Err(StakingError::EpochNotClosed { .. })
    ));
    assert!(matches!(
        new(ISSUANCE_CAP.atomic() - 2, 5, &[ok(4, 2, 0), ok(5, 1, 0)]),
        Err(StakingError::ReservedAboveCap { .. })
    ));
    assert!(matches!(
        EpochSupplyState::new(atoms(1), atoms(2), 0, &[]),
        Err(StakingError::Accounting(
            AccountingError::BurnExceedsIssued { .. }
        ))
    ));
    let state = new(ISSUANCE_CAP.atomic() - 3, 5, &[ok(5, 1, 0), ok(4, 2, 0)]).unwrap();
    assert_eq!(state.unreserved_capacity(), Amount::ZERO);
    assert_eq!(state.open_epochs().count(), 2);
    assert_eq!(restore(&state), state);
    // Genesis has no epoch below zero.
    assert_eq!(EpochSupplyState::genesis().open_epochs().count(), 1);
    assert_eq!(
        EpochSupplyState::new(Amount::ZERO, Amount::ZERO, 0, &[]).unwrap(),
        EpochSupplyState::genesis()
    );
}

#[test]
fn burns_never_restore_capacity_or_budget() {
    let mut state = EpochSupplyState::genesis();
    for height in 0..=L {
        state.issue_block(height, Amount::ZERO).unwrap();
    }
    let reserved = state.reserved_staking();
    let unreserved = state.unreserved_capacity();
    state.burn(atoms(1_000)).unwrap();
    assert_eq!(state.reserved_staking(), reserved);
    assert_eq!(state.unreserved_capacity(), unreserved);
    assert_eq!(
        state.outstanding().atomic(),
        state.cumulative_issued().atomic() - 1_000
    );
    assert!(state.burn(atoms(u64::MAX)).is_err());
}

#[test]
fn epoch_model_matches_per_block_model_for_coinbase_far_from_the_cap() {
    // Far from the cap the reservation never clips, so miner and development shares
    // are exactly the per-block model's with no staking earned.
    let mut epoch_state = EpochSupplyState::genesis();
    let mut block_state = SupplyState::genesis();
    for height in (0..30_000).step_by(7) {
        let a = epoch_state.issue_block(height, Amount::ZERO).unwrap();
        let b = block_state.issue_block(height, Amount::ZERO).unwrap();
        assert_eq!(a.budget(), b.budget());
        assert_eq!(a.actual_issued(), b.actual_issued());
    }
    assert_eq!(
        epoch_state.cumulative_issued(),
        block_state.cumulative_issued()
    );
}

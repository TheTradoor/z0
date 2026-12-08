//! Check the epoch staking accounting against the independent reference model
//! (`research/emission/reference_model.py --staking-epochs`).

use z0_core::{Amount, EpochStakingBudget, EpochSupplyState, StakingError, ISSUANCE_CAP};

const VECTORS: &str = include_str!("../../../research/emission/staking_epochs.csv");

const COLUMNS: [&str; 20] = [
    "scenario",
    "step",
    "op",
    "height_from",
    "height_to",
    "claim_epoch",
    "amount_atoms",
    "outcome",
    "miner_atoms",
    "development_atoms",
    "staking_budget_atoms",
    "expired_atoms",
    "issued_delta_atoms",
    "cumulative_issued_atoms",
    "cumulative_burned_atoms",
    "current_epoch",
    "reserved_atoms",
    "remaining_cap_atoms",
    "unreserved_atoms",
    "open_epochs",
];

fn open_text(state: &EpochSupplyState) -> String {
    state
        .open_epochs()
        .map(|r| {
            format!(
                "{}:{}:{}",
                r.epoch(),
                r.budget().atomic(),
                r.claimed().atomic()
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn parse_open(text: &str) -> Vec<EpochStakingBudget> {
    text.split(';')
        .filter(|item| !item.is_empty())
        .map(|item| {
            let parts: Vec<u64> = item.split(':').map(|p| p.parse().unwrap()).collect();
            EpochStakingBudget::new(
                parts[0],
                Amount::from_atomic(parts[1]),
                Amount::from_atomic(parts[2]),
            )
            .unwrap()
        })
        .collect()
}

fn outcome(result: Result<(), StakingError>) -> &'static str {
    match result {
        Ok(()) => "ok",
        Err(StakingError::EpochNotClosed { .. }) => "refused_epoch_not_closed",
        Err(StakingError::ClaimWindowClosed { .. }) => "refused_claim_window_closed",
        Err(StakingError::ClaimExceedsBudget { .. }) => "refused_claim_exceeds_budget",
        Err(StakingError::ZeroClaim) => "refused_zero_claim",
        Err(other) => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn independent_epoch_vectors_match_every_step() {
    let mut lines = VECTORS.lines();
    let header: Vec<_> = lines.next().unwrap().split(',').collect();
    assert_eq!(header, COLUMNS);
    let mut state = EpochSupplyState::genesis();
    let mut rows = 0;
    let mut scenarios = std::collections::BTreeSet::new();
    let mut blocks = 0u64;
    let mut refused = 0;
    for line in lines {
        let fields: Vec<_> = line.split(',').collect();
        assert_eq!(fields.len(), COLUMNS.len());
        let field = |name: &str| fields[COLUMNS.iter().position(|c| *c == name).unwrap()];
        let value = |name: &str| field(name).parse::<u64>().unwrap();
        let amount = |name: &str| Amount::from_atomic(value(name));
        let id = format!("{}#{}", field("scenario"), field("step"));
        scenarios.insert(field("scenario").to_owned());
        let before = state;
        match field("op") {
            "restore" => {
                state = EpochSupplyState::new(
                    amount("cumulative_issued_atoms"),
                    amount("cumulative_burned_atoms"),
                    value("current_epoch"),
                    &parse_open(field("open_epochs")),
                )
                .unwrap();
                assert_eq!(field("outcome"), "ok");
            }
            "blocks" => {
                let issued_before = state.cumulative_issued();
                let (mut miner, mut dev, mut stake, mut expired) = (0u64, 0u64, 0u64, 0u64);
                for height in value("height_from")..=value("height_to") {
                    let quote = state.block_budget(height).unwrap();
                    let receipt = state.issue_block(height, Amount::ZERO).unwrap();
                    assert_eq!(receipt.budget(), quote, "{id} at {height}");
                    assert_eq!(
                        receipt.actual_issued().atomic(),
                        receipt.miner().atomic() + receipt.development_maintenance().atomic()
                    );
                    miner += receipt.miner().atomic();
                    dev += receipt.development_maintenance().atomic();
                    stake += receipt.staking_budget().atomic();
                    expired += receipt.expired_staking().atomic();
                    assert!(
                        state.cumulative_issued().atomic() + state.reserved_staking().atomic()
                            <= ISSUANCE_CAP.atomic()
                    );
                    blocks += 1;
                }
                assert_eq!(field("outcome"), "ok", "{id}");
                assert_eq!(miner, value("miner_atoms"), "{id}");
                assert_eq!(dev, value("development_atoms"), "{id}");
                assert_eq!(stake, value("staking_budget_atoms"), "{id}");
                assert_eq!(expired, value("expired_atoms"), "{id}");
                assert_eq!(
                    state.cumulative_issued().atomic() - issued_before.atomic(),
                    miner + dev,
                    "{id}"
                );
            }
            "claim" => {
                let epoch = value("claim_epoch");
                let requested = amount("amount_atoms");
                let claimable = state.claimable(epoch);
                let result = state.issue_staking_claim(epoch, requested);
                if let Ok(claim) = result {
                    assert_eq!(claim.amount(), requested, "{id}");
                    assert_eq!(claim.epoch(), epoch, "{id}");
                    assert_eq!(
                        claim.remaining().atomic(),
                        claimable.atomic() - requested.atomic()
                    );
                } else {
                    assert_eq!(state, before, "{id}: refused claim changed state");
                    refused += 1;
                }
                assert_eq!(outcome(result.map(|_| ())), field("outcome"), "{id}");
            }
            other => panic!("unknown op {other}"),
        }
        let delta = state.cumulative_issued().atomic()
            - if field("op") == "restore" {
                state.cumulative_issued().atomic()
            } else {
                before.cumulative_issued().atomic()
            };
        assert_eq!(delta, value("issued_delta_atoms"), "{id}");
        assert_eq!(
            state.cumulative_issued(),
            amount("cumulative_issued_atoms"),
            "{id}"
        );
        assert_eq!(
            state.cumulative_burned(),
            amount("cumulative_burned_atoms"),
            "{id}"
        );
        assert_eq!(state.current_epoch(), value("current_epoch"), "{id}");
        assert_eq!(state.reserved_staking(), amount("reserved_atoms"), "{id}");
        assert_eq!(
            state.remaining_issuance(),
            amount("remaining_cap_atoms"),
            "{id}"
        );
        assert_eq!(
            state.unreserved_capacity(),
            amount("unreserved_atoms"),
            "{id}"
        );
        assert_eq!(open_text(&state), field("open_epochs"), "{id}");
        // Restore round-trip after every step.
        let restored = EpochSupplyState::new(
            state.cumulative_issued(),
            state.cumulative_burned(),
            state.current_epoch(),
            &state.open_epochs().collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(restored, state, "{id}");
        rows += 1;
    }
    assert_eq!(rows, 65);
    assert_eq!(scenarios.len(), 9);
    assert_eq!(refused, 16);
    assert!(blocks > 20_000);
}

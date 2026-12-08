//! The fee floor of payments (`FeeFloor`): refused below it, burned, never paid to the miner.

use super::split_coinbase::{body, chain_with, expanded, extend, miner, openings, BURN};
use super::*;
use crate::issuance::RewardRole;
use z0_relation::{AttachmentEntry, PaymentAttachment};

const FLOOR: FeeFloor = FeeFloor { base: 500, per_item: 20 };

#[test]
fn fee_floor_follows_the_shape() {
    assert_eq!(FLOOR.of(1, 2), Some(560));
    assert_eq!(FLOOR.of(8, 16), Some(980));
    assert_eq!(FeeFloor { base: 0, per_item: 0 }.of(8, 8), Some(0));
    assert_eq!(FeeFloor { base: u64::MAX, per_item: 1 }.of(1, 1), None);
    assert_eq!(FeeFloor { base: 0, per_item: u64::MAX }.of(1, 1), None);
}

#[test]
fn payment_below_the_floor_is_refused_and_the_floor_is_burned() {
    let mut l = chain_with(1, Some(FLOOR));
    let anchor = l.note_root_at(1).unwrap();
    let floor = FLOOR.of(2, 1).unwrap();
    let pay = |l: &Ledger, fee: u64, attachment: Vec<u8>| pay_attached(l, anchor, &[nul(60), nul(61)], &[commit(160)], fee, Some(attachment));
    let tip = l.tip_id();
    let try_block = |l: &mut Ledger, tx: &PaymentTx, tag: u64| {
        let opens = openings(l, std::slice::from_ref(tx), &[], tag).unwrap();
        let b = body(l, &opens, vec![tx.clone()], tag);
        l.accept_block(tip, b)
    };

    // One atom short.
    let short = pay(&l, floor - 1, vec![]);
    assert_eq!(payment_error(try_block(&mut l, &short, 1)), PaymentReject::FeeBelowFloor { needed: floor, fee: floor - 1 });
    // A registration's burn does not count towards the floor. The mempool's check agrees.
    let registration = PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Registration(miner(9))]).unwrap().to_bytes();
    let short = pay(&l, BURN + floor - 1, registration.clone());
    let refusal = PaymentReject::FeeBelowFloor { needed: BURN + floor, fee: BURN + floor - 1 };
    assert_eq!(payment_error(try_block(&mut l, &short, 2)), refusal);
    let statement = PaymentStatement::from_bytes(&short.statement).unwrap();
    assert_eq!(l.check_attachment(&short, &statement, l.tip_height() + 1).unwrap_err(), refusal);

    // Floor, registration burn and 7 atoms for the miner.
    let (burned, issued, records) = (l.total_burned(), l.total_issued(), l.burns().len());
    let budget = l.next_block_budget().unwrap();
    let tx = pay(&l, BURN + floor + 7, registration);
    assert_eq!(l.miner_fees(std::slice::from_ref(&tx), &[]), 7);
    // A miner note that takes the floor as well is refused.
    let mut greedy = openings(&l, std::slice::from_ref(&tx), &[], 3).unwrap();
    greedy[0].amount += floor;
    let r = l.accept_block(tip, body(&l, &greedy, vec![tx.clone()], 3));
    assert!(matches!(r, Err(LedgerError::Rewards(ref e)) if e.contains("add up")), "{r:?}");

    let id = extend(&mut l, std::slice::from_ref(&tx), &[]);
    let paid: u64 = expanded(&l, id).iter().filter(|o| o.role == RewardRole::Miner).map(|o| o.amount).sum();
    assert_eq!(paid, budget.miner().atomic() + 7);
    assert_eq!(l.total_burned() - burned, BURN + floor);
    assert_eq!(l.total_issued() - issued, budget.coinbase_issued().atomic());
    let new: Vec<_> = l.burns()[records..].iter().map(|b| (b.kind, b.amount, b.payment == [0; 64])).collect();
    assert_eq!(new, vec![(BurnKind::Registration, BURN, false), (BurnKind::Fee, floor, true)]);
    assert_eq!(l.burns().iter().map(|b| b.amount).sum::<u64>(), l.total_burned());

    // A reorg takes the burn back.
    l.reorganize_to(tip).unwrap();
    assert_eq!((l.total_burned(), l.burns().len()), (burned, records));
}

#[test]
fn fee_floor_is_a_rule_of_the_chain() {
    let (plain, floored) = (chain_with(0, None), chain_with(0, Some(FLOOR)));
    assert_eq!((plain.fee_floor(), floored.fee_floor()), (None, Some(&FLOOR)));
    assert_ne!(plain.state_digest(), floored.state_digest());
    assert_ne!(chain_with(0, Some(FeeFloor { base: 501, ..FLOOR })).state_digest(), floored.state_digest());
    let mut l = floored;
    assert_eq!(l.set_fee_floor(FLOOR), Err(LedgerError::RulesLocked));
    // Burns are counted on a chain with note version 3 only.
    let mut old = ledger();
    assert!(matches!(old.set_fee_floor(FLOOR), Err(LedgerError::InvalidRules(_))));
    let mut fresh = ledger();
    fresh.set_note_version(3).unwrap();
    assert!(matches!(fresh.set_fee_floor(FeeFloor { base: u64::MAX, per_item: 1 }), Err(LedgerError::InvalidRules(_))));
    fresh.set_fee_floor(FLOOR).unwrap();

    // Without the rule a payment may pay nothing, as before.
    let mut free = chain_with(0, None);
    let anchor = free.note_root_at(1).unwrap();
    let tx = pay_attached(&free, anchor, &[nul(70)], &[commit(170)], 0, Some(vec![]));
    let burned = free.total_burned();
    extend(&mut free, &[tx], &[]);
    assert_eq!(free.total_burned(), burned);
}

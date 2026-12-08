//! A block's miner named by its full capability is registered for free (docs/short-addresses.md
//! section 2.3): bounded by the block, after the block's payments, undone with the block.

use super::split_coinbase::{body, miner, rule, BURN};
use super::*;
use crate::issuance::{RewardOpening, HANDLE_REWARD_OPENING_BYTES};
use z0_core::EmissionParams;
use z0_relation::{AttachmentEntry, PaymentAttachment, RecipientCapability};

fn fresh(activation_height: u64, max_per_block: u32) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule()));
    l.set_finality_depth(Some(0)).unwrap();
    l.set_note_version(3).unwrap();
    l.set_registry(RegistryParams { activation_height, burn: BURN, max_per_block }).unwrap();
    let (outs, opens) = rule().genesis_rewards(&[0; 64]).unwrap();
    let opens = l.compact_reward_openings(opens);
    l.set_genesis_emission(EmissionParams::main(), outs, opens).unwrap();
    l
}

/// A block on the tip that pays the whole miner share to `who`.
fn body_to(l: &Ledger, who: &RecipientCapability, payments: Vec<PaymentTx>, tag: u64) -> BlockBody {
    let budget = l.next_block_budget().unwrap();
    let fees = l.miner_fees(&payments, &[]);
    let (_, opens) = rule().rewards_for_budget_with_payouts(l.tip_height() + 1, &budget, fees, &who.to_bytes(), &[], &tag.to_be_bytes()).unwrap();
    let opens: Vec<RewardOpening> = opens.iter().map(|o| RewardOpening::from_bytes(o).unwrap()).collect();
    body(l, &opens, payments, tag)
}

fn mine_to(l: &mut Ledger, who: &RecipientCapability, payments: Vec<PaymentTx>) -> BlockId {
    let tag = 7_000 + l.tip_height();
    let b = body_to(l, who, payments, tag);
    let tip = l.tip_id();
    l.accept_block(tip, b).unwrap().0
}

fn registers(l: &Ledger, caps: &[RecipientCapability], fee: u64, n: u8) -> PaymentTx {
    let anchor = l.note_root_at(1).unwrap();
    let entries = caps.iter().cloned().map(AttachmentEntry::Registration).collect();
    let attachment = PaymentAttachment::new(CHAIN, entries).unwrap().to_bytes();
    pay_attached(l, anchor, &[nul(n)], &[commit(100 + n)], fee, Some(attachment))
}

fn is_registered(l: &Ledger, who: &RecipientCapability) -> bool {
    l.registered(&who.registry_handle()).is_some()
}

#[test]
fn a_full_miner_opening_registers_the_miner_for_free() {
    let mut l = fresh(0, 32);
    let (a, b) = (miner(7), miner(8));
    let before = l.state_digest();
    let b1 = mine_to(&mut l, &a, vec![]);
    let entry = l.registered(&a.registry_handle()).unwrap();
    assert_eq!((entry.capability.clone(), entry.height, entry.index), (a.to_bytes(), 1, 0));
    assert_eq!((l.registry_snapshot().0, l.total_burned(), l.burns().len()), (1, 0, 0));
    assert_ne!(l.state_digest(), before);
    // The block keeps its full opening, and RPC serves the same full openings as before.
    let stored = &l.blocks[&b1].body().reward_openings;
    assert!(stored[0].len() > HANDLE_REWARD_OPENING_BYTES);
    assert_eq!(RewardOpening::from_bytes(&l.expand_reward_openings(stored).unwrap()[0]).unwrap().capability, a.to_bytes());

    // From the next block on the miner is named by its handle; nothing is registered again.
    let b2 = mine_to(&mut l, &a, vec![]);
    assert_eq!(l.blocks[&b2].body().reward_openings[0].len(), HANDLE_REWARD_OPENING_BYTES);
    assert_eq!(l.registry_snapshot().0, 1);

    // A payment of the block registers the same miner: the payment's entry stands, with its
    // burn, and the free one is skipped.
    let tx = registers(&l, &[b.clone()], BURN, 1);
    mine_to(&mut l, &b, vec![tx]);
    let entry = l.registered(&b.registry_handle()).unwrap();
    assert_eq!((entry.height, entry.index), (3, 1));
    assert_eq!((l.registry_snapshot().0, l.total_burned()), (2, BURN));
    assert_eq!(l.burns().iter().filter(|r| r.kind == BurnKind::Registration).count(), 1);
}

#[test]
fn the_free_registration_needs_room_in_the_block_and_an_open_registry() {
    // Two registrations a block: two paid ones leave no room for the miner.
    let mut l = fresh(0, 2);
    let (a, b, c, d) = (miner(1), miner(2), miner(3), miner(4));
    mine_to(&mut l, &a, vec![]);
    let tx = registers(&l, &[b.clone(), c.clone()], 2 * BURN, 1);
    mine_to(&mut l, &d, vec![tx]);
    assert!(is_registered(&l, &b) && is_registered(&l, &c) && !is_registered(&l, &d));
    assert_eq!(l.registry_snapshot().0, 3);
    // One paid registration leaves room for it.
    let e = miner(5);
    let tx = registers(&l, &[e.clone()], BURN, 2);
    mine_to(&mut l, &d, vec![tx]);
    assert!(is_registered(&l, &d) && is_registered(&l, &e));
    assert_eq!((l.registry_snapshot().0, l.total_burned()), (5, 3 * BURN));

    // Below the activation height nothing is registered, from it on the miner is.
    let mut l = fresh(3, 32);
    mine_to(&mut l, &a, vec![]);
    mine_to(&mut l, &a, vec![]);
    assert!(!is_registered(&l, &a));
    mine_to(&mut l, &a, vec![]);
    assert_eq!(l.registered(&a.registry_handle()).unwrap().height, 3);
}

#[test]
fn a_disconnected_block_takes_its_free_registration_with_it() {
    let mut l = fresh(0, 32);
    let (a, b) = (miner(1), miner(2));
    let g = l.genesis_id();
    let (body_a, body_b) = (body_to(&l, &a, vec![], 1), body_to(&l, &b, vec![], 2));
    let empty = l.state_digest();
    let (x, _) = l.accept_block(g, body_a).unwrap();
    let with_a = l.state_digest();
    let (y, _) = l.accept_block(g, body_b).unwrap();
    if l.tip_id() != y {
        l.reorganize_to(y).unwrap();
    }
    assert!(is_registered(&l, &b) && !is_registered(&l, &a));
    assert_eq!(l.registry_snapshot().0, 1);
    let with_b = l.state_digest();
    assert!(with_b != with_a && with_b != empty);
    l.reorganize_to(x).unwrap();
    assert!(is_registered(&l, &a) && !is_registered(&l, &b));
    assert_eq!(l.state_digest(), with_a);
    // On this branch b's handle names nobody, and b can be registered again.
    mine_to(&mut l, &b, vec![]);
    assert_eq!(l.registered(&b.registry_handle()).unwrap().height, 2);
}

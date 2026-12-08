//! Several miner notes in one block (`issuance::EmissionIssuance`): a main-rules chain of note
//! version 3 with a registry, real templates, and every way to break the rule.

use super::*;
use crate::issuance::{
    CompactRewardOpening, EmissionIssuance, RewardOpening, RewardRole, SplitIssuance, HANDLE_REWARD_OPENING_BYTES, MAX_MINER_OUTPUTS,
    MIN_MINER_OUTPUT_ATOMS,
};
use z0_core::EmissionParams;
use z0_relation::{AttachmentEntry, NullifierSecret, PaymentAttachment, RecipientCapability};

pub(super) const BURN: u64 = 1_000;
/// What a listed miner is paid in these tests (0.1 Z0).
pub(super) const PAYOUT: u64 = 2_000_000;

fn v3(n: u16) -> RecipientCapability {
    let (mut binding, mut secret) = ([0u8; 64], [0u8; 32]);
    binding[..2].copy_from_slice(&n.to_be_bytes());
    secret[..2].copy_from_slice(&n.to_be_bytes());
    RecipientCapability::new_v3(CHAIN, binding, recipient_key(), &NullifierSecret::from_bytes(secret)).unwrap()
}

pub(super) fn rule() -> EmissionIssuance {
    EmissionIssuance {
        split: SplitIssuance { chain_id: CHAIN, protocol_version: PROTOCOL, development_capability: v3(1).to_bytes() },
        emission: EmissionParams::main(),
        founders: [v3(2).to_bytes(), v3(3).to_bytes()],
        launch_reserve: v3(4).to_bytes(),
    }
}

/// Miner `i`; miner 0 is the block producer (the pool).
pub(super) fn miner(i: usize) -> RecipientCapability {
    v3(100 + i as u16)
}

fn payouts(miners: std::ops::Range<usize>) -> Vec<(Vec<u8>, u64)> {
    miners.map(|i| (miner(i).to_bytes(), PAYOUT)).collect()
}

/// The full openings of a template on the tip that pays `payouts` and the rest to miner 0.
pub(super) fn openings(l: &Ledger, payments: &[PaymentTx], payouts: &[(Vec<u8>, u64)], seed: u64) -> Result<Vec<RewardOpening>, String> {
    let budget = l.next_block_budget()?;
    let fees = l.miner_fees(payments, &[]);
    let (_, opens) = rule().rewards_for_budget_with_payouts(l.tip_height() + 1, &budget, fees, &miner(0).to_bytes(), payouts, &seed.to_be_bytes())?;
    Ok(opens.iter().map(|o| RewardOpening::from_bytes(o).unwrap()).collect())
}

/// The block `opens` define, in the form this chain carries. The commitments are recomputed,
/// so only a rule can refuse it.
pub(super) fn body(l: &Ledger, opens: &[RewardOpening], payments: Vec<PaymentTx>, tag: u64) -> BlockBody {
    let outs: Vec<Digest64> = opens.iter().map(|o| o.commitment(CHAIN, PROTOCOL).unwrap()).collect();
    let mut b = block(tag, &outs, payments);
    b.reward_openings = l.compact_reward_openings(opens.iter().map(RewardOpening::to_bytes).collect());
    b
}

pub(super) fn extend(l: &mut Ledger, payments: &[PaymentTx], payouts: &[(Vec<u8>, u64)]) -> BlockId {
    let seed = 1_000 + l.tip_height();
    let opens = openings(l, payments, payouts, seed).unwrap();
    let b = body(l, &opens, payments.to_vec(), seed);
    let tip = l.tip_id();
    l.accept_block(tip, b).unwrap().0
}

fn chain(registered: usize) -> Ledger {
    chain_with(registered, None)
}

pub(super) fn chain_with(registered: usize, floor: Option<FeeFloor>) -> Ledger {
    chain_under(registered, floor, None)
}

/// A chain under the main emission on which miners `0..registered` have short addresses,
/// with or without a fee floor and reward accounts.
pub(super) fn chain_under(registered: usize, floor: Option<FeeFloor>, accounts: Option<crate::accounts::RewardAccountParams>) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule()));
    l.set_finality_depth(Some(0)).unwrap();
    l.set_note_version(3).unwrap();
    l.set_registry(RegistryParams { activation_height: 0, burn: BURN, max_per_block: 32 }).unwrap();
    if let Some(floor) = floor {
        l.set_fee_floor(floor).unwrap();
    }
    if let Some(accounts) = accounts {
        l.set_reward_accounts(accounts).unwrap();
    }
    let (outs, opens) = rule().genesis_rewards(&[0; 64]).unwrap();
    let opens = l.compact_reward_openings(opens);
    l.set_genesis_emission(EmissionParams::main(), outs, opens).unwrap();
    extend(&mut l, &[], &[]);
    let anchor = l.note_root_at(1).unwrap();
    // Block 1 registered miner 0 for free.
    let all: Vec<usize> = (0..registered).filter(|i| l.registered(&miner(*i).registry_handle()).is_none()).collect();
    for (n, group) in all.chunks(32).enumerate() {
        let entries = group.iter().map(|i| AttachmentEntry::Registration(miner(*i))).collect();
        let attachment = PaymentAttachment::new(CHAIN, entries).unwrap().to_bytes();
        let fee = BURN * group.len() as u64 + floor.map_or(0, |f| f.of(1, 1).unwrap());
        let tx = pay_attached(&l, anchor, &[nul(n as u8)], &[commit(200 + n as u8)], fee, Some(attachment));
        extend(&mut l, &[tx], &[]);
    }
    l
}

fn refused(l: &mut Ledger, opens: &[RewardOpening], why: &str) {
    let (digest, tip) = (l.state_digest(), l.tip_id());
    let r = l.accept_block(tip, body(l, opens, vec![], 9_000));
    assert!(matches!(r, Err(LedgerError::Rewards(ref e)) if e.contains(why)), "{why}: {r:?}");
    assert_eq!((l.state_digest(), l.tip_id()), (digest, tip));
}

/// The full reward openings of block `id`.
pub(super) fn expanded(l: &Ledger, id: BlockId) -> Vec<RewardOpening> {
    l.expand_reward_openings(&l.blocks[&id].body().reward_openings).unwrap().iter().map(|o| RewardOpening::from_bytes(o).unwrap()).collect()
}

#[test]
fn split_coinbase_pays_256_miners_and_issues_the_same_total() {
    let (mut one, mut many) = (chain(MAX_MINER_OUTPUTS), chain(MAX_MINER_OUTPUTS));
    let (issued, notes) = (one.total_issued(), one.note_count());
    let budget = one.next_block_budget().unwrap();
    let single = extend(&mut one, &[], &[]);
    let split = extend(&mut many, &[], &payouts(1..MAX_MINER_OUTPUTS));

    // The block issues the same atoms however the miner share is split.
    assert_eq!(one.total_issued() - issued, budget.coinbase_issued().atomic());
    assert_eq!(many.total_issued(), one.total_issued());
    assert_eq!(many.epoch_supply(), one.epoch_supply());
    assert_eq!((one.note_count(), many.note_count()), (notes + 4, notes + 3 + MAX_MINER_OUTPUTS as u64));

    let opens = expanded(&many, split);
    let (miners, fixed) = opens.split_at(MAX_MINER_OUTPUTS);
    assert!(miners.iter().all(|o| o.role == RewardRole::Miner));
    assert_eq!(miners.iter().map(|o| o.amount).sum::<u64>(), budget.miner().atomic());
    assert_eq!((miners[0].capability.clone(), miners[0].amount), (miner(0).to_bytes(), budget.miner().atomic() - (MAX_MINER_OUTPUTS as u64 - 1) * PAYOUT));
    for (i, o) in miners.iter().enumerate().skip(1) {
        assert_eq!((o.capability.clone(), o.amount), (miner(i).to_bytes(), PAYOUT));
    }
    // Development and founders are what they are in the block with one miner note.
    let plain = expanded(&one, single);
    assert_eq!(fixed, &plain[1..]);
    let [f1, f2] = budget.founders();
    assert_eq!(
        fixed.iter().map(|o| (o.role, o.amount)).collect::<Vec<_>>(),
        vec![(RewardRole::Development, budget.development_maintenance().atomic()), (RewardRole::Founder, f1.atomic()), (RewardRole::Founder, f2.atomic())]
    );
    // Every miner is carried by handle, and each note is a leaf of its own.
    let carried = &many.blocks[&split].body();
    assert!(carried.reward_openings[..MAX_MINER_OUTPUTS].iter().all(|o| o.len() == HANDLE_REWARD_OPENING_BYTES));
    let unique: HashSet<_> = carried.reward_outputs.iter().collect();
    assert_eq!(unique.len(), MAX_MINER_OUTPUTS + 3);
}

#[test]
fn split_coinbase_splits_the_fees_too() {
    let mut l = chain(3);
    let anchor = l.note_root_at(1).unwrap();
    let fee = 77_777;
    let tx = pay_attached(&l, anchor, &[nul(50)], &[commit(150)], fee, Some(vec![]));
    let budget = l.next_block_budget().unwrap();
    // Notes that add up to the share alone leave the fees unpaid.
    let without = openings(&l, &[], &payouts(1..3), 1).unwrap();
    let tip = l.tip_id();
    let r = l.accept_block(tip, body(&l, &without, vec![tx.clone()], 1));
    assert!(matches!(r, Err(LedgerError::Rewards(ref e)) if e.contains("add up")), "{r:?}");
    let (issued, fees) = (l.total_issued(), l.total_fees());
    let id = extend(&mut l, &[tx], &payouts(1..3));
    let opens = expanded(&l, id);
    assert_eq!(opens[..3].iter().map(|o| o.amount).sum::<u64>(), budget.miner().atomic() + fee);
    assert_eq!((opens[1].amount, opens[2].amount), (PAYOUT, PAYOUT));
    // Fees are not issuance.
    assert_eq!((l.total_issued() - issued, l.total_fees() - fees), (budget.coinbase_issued().atomic(), u128::from(fee)));
}

#[test]
fn split_coinbase_refuses_every_broken_split() {
    let mut l = chain(MAX_MINER_OUTPUTS + 2);
    let base = openings(&l, &[], &payouts(1..MAX_MINER_OUTPUTS), 5).unwrap();
    let dev = MAX_MINER_OUTPUTS;
    let with = |change: &dyn Fn(&mut Vec<RewardOpening>)| {
        let mut o = base.clone();
        change(&mut o);
        o
    };
    let extra = |i: usize, amount: u64| RewardOpening { capability: miner(i).to_bytes(), amount, ..base[1].clone() };

    // A 258th miner note, paid for out of the first.
    let o = with(&|o| {
        o[0].amount -= PAYOUT;
        o.insert(dev, extra(MAX_MINER_OUTPUTS, PAYOUT));
    });
    refused(&mut l, &o, "at most 257 miner notes");
    // One atom more, one atom less.
    refused(&mut l, &with(&|o| o[0].amount += 1), "add up to the share plus");
    refused(&mut l, &with(&|o| o[7].amount -= 1), "add up to at least");
    // A note below the minimum and a note of nothing, the total unchanged.
    let o = with(&|o| {
        o[0].amount += PAYOUT - (MIN_MINER_OUTPUT_ATOMS - 1);
        o[1].amount = MIN_MINER_OUTPUT_ATOMS - 1;
    });
    refused(&mut l, &o, "each of several miner notes");
    let o = with(&|o| {
        o[0].amount += PAYOUT;
        o[1].amount = 0;
    });
    refused(&mut l, &o, "0 atoms");
    // Amounts that wrap a 64-bit sum.
    let o = with(&|o| {
        o[0].amount = u64::MAX;
        o[1].amount = u64::MAX;
    });
    refused(&mut l, &o, "overflow");
    // Two notes to one recipient.
    refused(&mut l, &with(&|o| o[2].capability = o[1].capability.clone()), "same recipient");
    // A recipient without a short address travels as a full opening, which a split refuses.
    refused(&mut l, &with(&|o| o[1].capability = miner(500).to_bytes()), "registered handle");
    // A miner note after the development note, with money of its own.
    refused(&mut l, &with(&|o| o.insert(dev + 1, extra(MAX_MINER_OUTPUTS, PAYOUT))), "after the miner notes");
    // The development share taken by a miner.
    let o = with(&|o| {
        o[0].amount += o[dev].amount;
        o.remove(dev);
    });
    refused(&mut l, &o, "after the miner notes");
    // A founder paid one atom less, the atom moved to a miner.
    let o = with(&|o| {
        o[0].amount += 1;
        o[dev + 1].amount -= 1;
    });
    refused(&mut l, &o, "Founder reward must be");

    // A handle nobody registered, and an output that is not the note its opening defines.
    let good = body(&l, &base, vec![], 9_100);
    let (digest, tip) = (l.state_digest(), l.tip_id());
    let mut b = good.clone();
    b.reward_openings[1] =
        CompactRewardOpening::ByHandle { handle: miner(500).registry_handle(), amount: PAYOUT, serial: base[1].serial, blinding: base[1].blinding }.to_bytes();
    let r = l.accept_block(tip, b);
    assert!(matches!(r, Err(LedgerError::Rewards(ref e)) if e.contains("not registered")), "{r:?}");
    let mut b = good.clone();
    b.reward_outputs.swap(1, 2);
    let r = l.accept_block(tip, b);
    assert!(matches!(r, Err(LedgerError::Rewards(ref e)) if e.contains("does not match")), "{r:?}");
    // The same output twice is one commitment twice.
    let mut b = good.clone();
    b.reward_outputs[2] = b.reward_outputs[1];
    b.reward_openings[2] = b.reward_openings[1].clone();
    assert!(l.accept_block(tip, b).is_err());
    let mut b = good.clone();
    b.reward_outputs.truncate(MAX_BLOCK_REWARD_OUTPUTS);
    b.reward_outputs.resize(MAX_BLOCK_REWARD_OUTPUTS + 1, commit(9));
    assert_eq!(l.accept_block(tip, b), Err(LedgerError::BlockLimits));
    assert_eq!(l.state_digest(), digest);

    // Untouched, the block is valid.
    let height = l.tip_height();
    l.accept_block(tip, good).unwrap();
    assert_eq!(l.tip_height(), height + 1);
}

#[test]
fn split_coinbase_needs_note_version_3_and_one_note_needs_nothing() {
    // One miner note: no registration, no minimum.
    let l = chain(0);
    let only = expanded(&l, l.tip_id());
    assert_eq!(only.iter().filter(|o| o.role == RewardRole::Miner).count(), 1);
    assert_ne!(l.blocks[&l.tip_id()].body().reward_openings[0].len(), HANDLE_REWARD_OPENING_BYTES);

    // The same rule on a chain with note version 2 pays one miner note only.
    let mut old = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule()));
    old.set_finality_depth(Some(0)).unwrap();
    let (outs, opens) = rule().genesis_rewards(&[0; 64]).unwrap();
    old.set_genesis_emission(EmissionParams::main(), outs, opens).unwrap();
    let g = old.genesis_id();
    let opens = openings(&old, &[], &payouts(1..3), 1).unwrap();
    let outs: Vec<Digest64> = opens.iter().map(|o| o.commitment(CHAIN, PROTOCOL).unwrap()).collect();
    let mut b = block(1, &outs, vec![]);
    b.reward_openings = opens.iter().map(RewardOpening::to_bytes).collect();
    let r = old.accept_block(g, b);
    assert!(matches!(r, Err(LedgerError::Rewards(ref e)) if e.contains("note version 3")), "{r:?}");
    let opens = openings(&old, &[], &[], 1).unwrap();
    let outs: Vec<Digest64> = opens.iter().map(|o| o.commitment(CHAIN, PROTOCOL).unwrap()).collect();
    let mut b = block(1, &outs, vec![]);
    b.reward_openings = opens.iter().map(RewardOpening::to_bytes).collect();
    old.accept_block(g, b).unwrap();
}

#[test]
fn split_coinbase_template_refuses_what_the_ledger_would() {
    let l = chain(MAX_MINER_OUTPUTS + 1);
    let total = l.next_block_budget().unwrap().miner().atomic();
    let err = |p: &[(Vec<u8>, u64)]| openings(&l, &[], p, 1).unwrap_err();
    assert!(err(&[(miner(1).to_bytes(), total + 1)]).contains("exceed"));
    assert!(err(&[(miner(1).to_bytes(), total - 1)]).contains("each of several miner notes"));
    assert!(err(&[(miner(1).to_bytes(), PAYOUT), (miner(2).to_bytes(), 0)]).contains("0 atoms"));
    assert!(err(&[(miner(1).to_bytes(), PAYOUT), (miner(1).to_bytes(), PAYOUT)]).contains("same recipient"));
    assert!(err(&[(miner(0).to_bytes(), PAYOUT)]).contains("same recipient"));
    assert!(err(&payouts(1..MAX_MINER_OUTPUTS + 1)).contains("at most 257 miner notes"));
    // 257 payouts that take everything: no note for the producer.
    let mut exact = payouts(1..MAX_MINER_OUTPUTS + 1);
    exact[0].1 = total - (MAX_MINER_OUTPUTS as u64 - 1) * PAYOUT;
    let opens = openings(&l, &[], &exact, 1).unwrap();
    assert_eq!(opens.iter().filter(|o| o.role == RewardRole::Miner).count(), MAX_MINER_OUTPUTS);
    assert_eq!(opens[0].capability, miner(1).to_bytes());
    // No payouts: the template every block had before.
    let (plain, split) = (openings(&l, &[], &[], 1).unwrap(), openings(&l, &[], &payouts(1..2), 1).unwrap());
    let budget = l.next_block_budget().unwrap();
    let (_, old) = rule().rewards_for_budget_with_fees(l.tip_height() + 1, &budget, 0, &miner(0).to_bytes(), &1u64.to_be_bytes()).unwrap();
    assert_eq!(plain.iter().map(RewardOpening::to_bytes).collect::<Vec<_>>(), old);
    // The first note keeps its serial and blinding; a listed miner gets its own.
    assert_eq!((split[0].serial, split[0].blinding), (plain[0].serial, plain[0].blinding));
    assert_ne!(split[1].serial, split[0].serial);
}

#[test]
fn split_coinbase_reorg_and_encoding() {
    let mut l = chain(MAX_MINER_OUTPUTS);
    let parent = l.tip_id();
    let (notes, issued) = (l.note_count(), l.total_issued());
    let a = extend(&mut l, &[], &payouts(1..MAX_MINER_OUTPUTS));
    let a_state = (l.state_digest(), l.note_count(), l.total_issued());
    l.reorganize_to(parent).unwrap();
    assert_eq!((l.note_count(), l.total_issued()), (notes, issued));
    let b = extend(&mut l, &[], &[]);
    let b_state = (l.state_digest(), l.note_count(), l.total_issued());
    assert_eq!((a_state.1, b_state.1, a_state.2), (notes + MAX_MINER_OUTPUTS as u64 + 3, notes + 4, b_state.2));
    l.reorganize_to(a).unwrap();
    assert_eq!((l.state_digest(), l.note_count(), l.total_issued()), a_state);
    l.reorganize_to(b).unwrap();
    assert_eq!((l.state_digest(), l.note_count(), l.total_issued()), b_state);

    // The body survives its encoding, and the two blocks differ by 255 notes of 174 bytes.
    let (split, plain) = (l.blocks[&a].body().clone(), l.blocks[&b].body().clone());
    let bytes = encode_block_body(&split, &[]);
    assert_eq!(decode_block_body(&bytes).unwrap().0, split);
    assert_eq!(bytes.len() - encode_block_body(&plain, &[]).len(), (MAX_MINER_OUTPUTS - 1) * (HANDLE_REWARD_OPENING_BYTES + 4 + 64));
}

/// Prints what a full coinbase costs a validator (`--nocapture`).
#[test]
fn split_coinbase_validation_cost() {
    let (mut one, mut many) = (chain(MAX_MINER_OUTPUTS), chain(MAX_MINER_OUTPUTS));
    let time = |l: &mut Ledger, p: &[(Vec<u8>, u64)]| {
        let opens = openings(l, &[], p, 3).unwrap();
        let b = body(l, &opens, vec![], 3);
        let (tip, bytes) = (l.tip_id(), encode_block_body(&b, &[]).len());
        let start = std::time::Instant::now();
        l.accept_block(tip, b).unwrap();
        (bytes, start.elapsed())
    };
    let (plain, split) = (time(&mut one, &[]), time(&mut many, &payouts(1..MAX_MINER_OUTPUTS)));
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1000.0;
    eprintln!(
        "coinbase with 1 miner note: {} bytes, accepted in {:.2} ms; with {MAX_MINER_OUTPUTS}: {} bytes (+{}), accepted in {:.2} ms",
        plain.0,
        ms(plain.1),
        split.0,
        split.0 - plain.0,
        ms(split.1)
    );
    assert!(split.0 < 48 * 1024);
}

#[test]
fn the_pool_note_is_the_one_with_the_unindexed_serial() {
    let l = chain(4);
    let height = l.tip_height() + 1;
    let seed = 7u64.to_be_bytes();
    let serial = crate::issuance::pool_note_serial(height, &seed);
    let opens = openings(&l, &[], &payouts(1..4), 7).unwrap();
    let pool: Vec<_> = opens.iter().filter(|o| o.serial == serial).collect();
    assert_eq!(pool.len(), 1);
    assert_eq!((pool[0].role, pool[0].capability.clone()), (RewardRole::Miner, miner(0).to_bytes()));
    // The whole amount in payouts: no note carries the pool serial.
    let budget = l.next_block_budget().unwrap();
    let all = budget.miner().atomic() - 2 * PAYOUT;
    let list = vec![(miner(1).to_bytes(), all), (miner(2).to_bytes(), PAYOUT), (miner(3).to_bytes(), PAYOUT)];
    let opens = openings(&l, &[], &list, 7).unwrap();
    assert_eq!(opens.iter().filter(|o| o.role == RewardRole::Miner).count(), 3);
    assert!(opens.iter().all(|o| o.serial != serial));
}

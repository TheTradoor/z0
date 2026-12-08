//! Reward accounts through blocks: credits instead of miner notes, claims, reorgs.

use super::split_coinbase::{chain_under, chain_with, miner, rule, PAYOUT};
use super::*;
use crate::accounts::{RewardAccountParams, MAX_BLOCK_CLAIMS};
use crate::issuance::{CompactRewardOpening, RewardOpening, RewardRole};
use z0_relation::RegistryHandle;

const MATURITY: u64 = 3;

fn accounts(registered: usize) -> Ledger {
    chain_under(registered, None, Some(RewardAccountParams { maturity_blocks: MATURITY }))
}

fn handle(i: usize) -> RegistryHandle {
    miner(i).registry_handle()
}

fn credits(miners: std::ops::Range<usize>) -> Vec<(RegistryHandle, u64)> {
    miners.map(|i| (handle(i), PAYOUT)).collect()
}

/// A block on the tip: the rest of the miner amount to miner 0, `credits`, and a claim of
/// `amount` for each of `claims`.
fn body_with(l: &Ledger, credits: &[(RegistryHandle, u64)], claims: &[(RegistryHandle, u64)], tag: u64) -> BlockBody {
    let budget = l.next_block_budget().unwrap();
    let (outs, opens) = rule().rewards_for_budget_with_credits(l.tip_height() + 1, &budget, 0, &miner(0).to_bytes(), &[], credits, &tag.to_be_bytes()).unwrap();
    let mut b = block(tag, &outs, vec![]);
    b.reward_openings = l.compact_reward_openings(opens);
    for (i, (handle, amount)) in claims.iter().enumerate() {
        let (serial, blinding) = ([i as u8 + 1; 32], [tag as u8; 32]);
        let capability = l.registered(handle).map(|e| e.capability.clone()).unwrap_or_else(|| miner(0).to_bytes());
        let note = RewardOpening { role: RewardRole::Miner, capability, amount: *amount, serial, blinding };
        b.reward_outputs.push(note.commitment(CHAIN, PROTOCOL).unwrap());
        b.reward_openings.push(CompactRewardOpening::Claim { handle: *handle, amount: *amount, serial, blinding }.to_bytes());
    }
    b
}

fn accept(l: &mut Ledger, b: BlockBody) -> Result<BlockId, LedgerError> {
    let tip = l.tip_id();
    l.accept_block(tip, b).map(|r| r.0)
}

fn mine(l: &mut Ledger, credits: &[(RegistryHandle, u64)], claims: &[(RegistryHandle, u64)]) -> BlockId {
    let tag = 5_000 + l.tip_height();
    let b = body_with(l, credits, claims, tag);
    accept(l, b).unwrap()
}

fn refused(l: &mut Ledger, b: BlockBody, why: &str) {
    let digest = l.state_digest();
    let r = accept(l, b);
    assert!(matches!(r, Err(LedgerError::Rewards(ref e)) if e.contains(why)), "{why}: {r:?}");
    assert_eq!(l.state_digest(), digest);
}

#[test]
fn credits_are_issued_once_and_leave_as_one_note() {
    let mut l = accounts(4);
    let budget = l.next_block_budget().unwrap();
    let (issued, notes) = (l.total_issued(), l.note_count());

    // Three credits and the rest to miner 0: the same issuance, no leaf for a credit.
    let first = l.tip_height() + 1;
    mine(&mut l, &credits(1..4), &[]);
    assert_eq!(l.total_issued() - issued, budget.coinbase_issued().atomic());
    assert_eq!(l.note_count(), notes + 4);
    assert_eq!(l.reward_account_totals(), (3 * PAYOUT, 0, 3 * PAYOUT));
    assert_eq!(l.reward_credits(&handle(1)), vec![(first, PAYOUT)]);
    mine(&mut l, &credits(1..2), &[]);
    assert_eq!(l.reward_credits(&handle(1)), vec![(first, PAYOUT), (first + 1, PAYOUT)]);

    // One block before the first credit is mature a claim is refused.
    while l.tip_height() + 1 < first + MATURITY - 1 {
        mine(&mut l, &[], &[]);
    }
    assert_eq!(l.tip_height() + 1, first + MATURITY - 1);
    assert_eq!(l.claimable_reward(&handle(1)), 0);
    let early = body_with(&l, &[], &[(handle(1), PAYOUT)], 1);
    refused(&mut l, early, "ClaimAmount");
    mine(&mut l, &[], &[]);

    // At first + MATURITY exactly the first credit can be claimed, the second not yet.
    assert_eq!(l.tip_height() + 1, first + MATURITY);
    assert_eq!(l.claimable_reward(&handle(1)), PAYOUT);
    for wrong in [PAYOUT - 1, PAYOUT + 1, 2 * PAYOUT] {
        let b = body_with(&l, &[], &[(handle(1), wrong)], 2);
        refused(&mut l, b, "ClaimAmount");
    }
    // The note must be the one the opening defines, to the registered capability.
    let mut other = body_with(&l, &[], &[(handle(1), PAYOUT)], 3);
    *other.reward_outputs.last_mut().unwrap() = commit(77);
    refused(&mut l, other, "not the note of its opening");
    let mut bare = body_with(&l, &[], &[(handle(1), PAYOUT)], 4);
    bare.reward_outputs.pop();
    assert!(accept(&mut l, bare).is_err());
    let twice = body_with(&l, &[], &[(handle(1), PAYOUT), (handle(1), PAYOUT)], 5);
    refused(&mut l, twice, "RepeatedClaim");
    let unknown = body_with(&l, &[], &[(handle(900), PAYOUT)], 6);
    refused(&mut l, unknown, "not registered");

    let (digest, tip, issued, notes) = (l.state_digest(), l.tip_id(), l.total_issued(), l.note_count());
    let budget = l.next_block_budget().unwrap();
    // What a template would claim for the account.
    let (output, opening) = l.claim_for_template(&handle(1), b"seed").unwrap();
    let CompactRewardOpening::Claim { handle: h, amount, serial, blinding } = CompactRewardOpening::from_bytes(&opening).unwrap() else { panic!("not a claim") };
    assert_eq!((h, amount), (handle(1), PAYOUT));
    let note = RewardOpening { role: RewardRole::Miner, capability: miner(1).to_bytes(), amount, serial, blinding };
    assert_eq!(note.commitment(CHAIN, PROTOCOL).unwrap(), output);
    assert!(l.claim_for_template(&handle(3), b"seed").is_some() && l.claim_for_template(&handle(0), b"seed").is_none());

    let claimed = mine(&mut l, &[], &[(handle(1), PAYOUT), (handle(2), PAYOUT)]);
    // The stored block reports its claim notes as full openings under their own role, in the
    // order of its reward outputs. The credits of other blocks have no opening.
    let stored = l.blocks[&claimed].body().clone();
    assert_eq!(l.reward_claim_count(&stored.reward_openings), 2);
    let full: Vec<RewardOpening> = l.expand_reward_openings(&stored.reward_openings).unwrap().iter().map(|o| RewardOpening::from_bytes(o).unwrap()).collect();
    assert_eq!(full.len(), stored.reward_outputs.len());
    for (o, c) in full.iter().zip(&stored.reward_outputs) {
        assert_eq!(o.commitment(CHAIN, PROTOCOL).unwrap(), *c);
    }
    assert_eq!(full.iter().map(|o| o.role).collect::<Vec<_>>()[4..], [RewardRole::Claim, RewardRole::Claim]);
    assert_eq!((full[4].capability.clone(), full[5].capability.clone()), (miner(1).to_bytes(), miner(2).to_bytes()));
    // A claim issues nothing and adds one leaf.
    assert_eq!(l.total_issued() - issued, budget.coinbase_issued().atomic());
    assert_eq!(l.note_count(), notes + 4 + 2);
    assert_eq!(l.reward_account_totals(), (4 * PAYOUT, 2 * PAYOUT, 2 * PAYOUT));
    assert_eq!(l.reward_credits(&handle(1)), vec![(first + 1, PAYOUT)]);
    assert_eq!(l.reward_credits(&handle(2)), vec![]);
    // What was claimed cannot be claimed again; the next credit matures one block later.
    assert_eq!((l.claimable_reward(&handle(2)), l.claimable_reward(&handle(1))), (0, PAYOUT));
    let again = body_with(&l, &[], &[(handle(2), PAYOUT)], 7);
    refused(&mut l, again, "ClaimAmount");

    // A reorg gives the credits back.
    l.reorganize_to(tip).unwrap();
    assert_eq!(l.state_digest(), digest);
    assert_eq!(l.reward_account_totals(), (4 * PAYOUT, 0, 4 * PAYOUT));
    assert_eq!(l.claimable_reward(&handle(2)), PAYOUT);
}

#[test]
fn credits_follow_the_rules_of_miner_notes() {
    let mut l = accounts(4);
    let budget = l.next_block_budget().unwrap();
    let share = budget.miner().atomic();
    let small = crate::issuance::MIN_MINER_OUTPUT_ATOMS - 1;

    // Built by hand: the template builder refuses these itself.
    let by_hand = |l: &Ledger, miner_amount: u64, credits: &[(RegistryHandle, u64)], tag: u64| {
        let mut b = body_with(l, &[], &[], tag);
        let mut opens: Vec<RewardOpening> = l.expand_reward_openings(&b.reward_openings).unwrap().iter().map(|o| RewardOpening::from_bytes(o).unwrap()).collect();
        opens[0].amount = miner_amount;
        b.reward_outputs = opens.iter().map(|o| o.commitment(CHAIN, PROTOCOL).unwrap()).collect();
        b.reward_openings = l.compact_reward_openings(opens.iter().map(RewardOpening::to_bytes).collect());
        b.reward_openings.extend(credits.iter().map(|(handle, amount)| CompactRewardOpening::Credit { handle: *handle, amount: *amount }.to_bytes()));
        b
    };
    let b = by_hand(&l, share - small, &[(handle(1), small)], 1);
    refused(&mut l, b, "at least");
    let b = by_hand(&l, share - PAYOUT, &[(handle(1), PAYOUT + 1)], 2);
    refused(&mut l, b, "add up");
    let b = by_hand(&l, share - PAYOUT + 1, &[(handle(1), PAYOUT - 1)], 3);
    let tip = l.tip_id();
    accept(&mut l, b).unwrap();
    l.reorganize_to(tip).unwrap();
    let b = by_hand(&l, share, &[(handle(1), PAYOUT)], 4);
    refused(&mut l, b, "add up");
    // The producer's own handle as a credit next to its note, and a handle twice.
    let b = by_hand(&l, share - PAYOUT, &[(handle(0), PAYOUT)], 5);
    refused(&mut l, b, "same recipient");
    let b = by_hand(&l, share - 2 * PAYOUT, &[(handle(1), PAYOUT), (handle(1), PAYOUT)], 6);
    refused(&mut l, b, "same recipient");
    let b = by_hand(&l, share - PAYOUT, &[(handle(900), PAYOUT)], 7);
    refused(&mut l, b, "not registered");
    let b = by_hand(&l, share, &[(handle(1), 0)], 8);
    refused(&mut l, b, "0 atoms");
    // Credits come after the notes and before the claims.
    let mut b = by_hand(&l, share - PAYOUT, &[(handle(1), PAYOUT)], 9);
    b.reward_openings.rotate_right(1);
    refused(&mut l, b, "notes, then credits, then claims");

    // The template builder agrees with the ledger.
    let build = |credits: &[(RegistryHandle, u64)]| rule().rewards_for_budget_with_credits(l.tip_height() + 1, &budget, 0, &miner(0).to_bytes(), &[], credits, b"s");
    assert!(build(&[(handle(1), small)]).is_err());
    assert!(build(&[(handle(1), share + 1)]).is_err());
    assert!(build(&[(handle(0), PAYOUT)]).is_err());
    assert!(build(&[(handle(1), PAYOUT), (handle(1), PAYOUT)]).is_err());
    // The role of a claim note is never a block's own opening.
    let mut b = body_with(&l, &[], &[], 11);
    let mut o = RewardOpening::from_bytes(&l.expand_reward_openings(&b.reward_openings).unwrap()[0]).unwrap();
    o.role = RewardRole::Claim;
    b.reward_openings[0] = o.to_bytes();
    assert!(accept(&mut l, b).is_err());
    // All of the miner amount as credits: no miner note at all.
    let all = body_with(&l, &[(handle(1), share - PAYOUT), (handle(2), PAYOUT)], &[], 10);
    assert_eq!(all.reward_outputs.len(), 3);
    accept(&mut l, all).unwrap();
}

#[test]
fn reward_accounts_are_a_rule_of_the_chain() {
    let (plain, with) = (chain_with(2, None), accounts(2));
    assert!(plain.reward_account_params().is_none() && with.reward_account_params().is_some());

    // A chain without accounts takes neither form.
    let mut plain = plain;
    let credit = body_with(&plain, &[(handle(1), PAYOUT)], &[], 1);
    refused(&mut plain, credit, "no reward accounts");
    let mut claim = body_with(&plain, &[], &[], 2);
    claim.reward_outputs.push(commit(9));
    claim.reward_openings.push(CompactRewardOpening::Claim { handle: handle(1), amount: 1, serial: [0; 32], blinding: [0; 32] }.to_bytes());
    assert!(accept(&mut plain, claim).is_err());

    // Set once, before the first block, with a registry.
    let mut with = with;
    assert_eq!(with.set_reward_accounts(RewardAccountParams { maturity_blocks: 9 }), Err(LedgerError::RulesLocked));
    let mut fresh = ledger();
    assert!(matches!(fresh.set_reward_accounts(RewardAccountParams { maturity_blocks: 9 }), Err(LedgerError::InvalidRules(_))));

    // The digest binds the maturity and the accounts.
    let bare = |maturity_blocks| chain_under(0, None, Some(RewardAccountParams { maturity_blocks })).state_digest();
    assert_eq!(bare(MATURITY), bare(MATURITY));
    assert_ne!(bare(MATURITY), bare(MATURITY + 1));
    assert_ne!(bare(MATURITY), chain_with(0, None).state_digest());
    let (before, tip) = (with.state_digest(), with.tip_id());
    mine(&mut with, &credits(1..2), &[]);
    let credited = with.state_digest();
    with.reorganize_to(tip).unwrap();
    assert_eq!(with.state_digest(), before);
    mine(&mut with, &[], &[]);
    assert_ne!(with.state_digest(), credited);
}

#[test]
fn a_block_claims_for_at_most_16_handles() {
    let n = MAX_BLOCK_CLAIMS + 1;
    let mut l = accounts(n + 1);
    mine(&mut l, &credits(1..n + 1), &[]);
    for _ in 0..MATURITY - 1 {
        mine(&mut l, &[], &[]);
    }
    let all: Vec<_> = credits(1..n + 1);
    let b = body_with(&l, &[], &all, 1);
    refused(&mut l, b, "TooManyClaims");
    let notes = l.note_count();
    mine(&mut l, &[], &all[..MAX_BLOCK_CLAIMS]);
    assert_eq!(l.note_count(), notes + 4 + MAX_BLOCK_CLAIMS as u64);
    assert_eq!(l.reward_account_totals().2, PAYOUT);
    mine(&mut l, &[], &all[MAX_BLOCK_CLAIMS..]);
    assert_eq!(l.reward_account_totals(), (n as u64 * PAYOUT, n as u64 * PAYOUT, 0));
}

//! Two proof families on one chain: SHA256d AuxPoW (family 0) and Quantus QPoW (family 1).
use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::miner::mine;
use z0_mining::parents::ProofFamily;
use z0_mining::work::HALF_LIFE;
use z0_mining::{Chain, ChainError, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;
const SHA: usize = 0;
const QPOW: usize = 1;
const G: u64 = 1_800_000_000;

struct RejectProofs;
impl PaymentProofVerifier for RejectProofs {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments".into())
    }
}
struct TestRewards;
impl RewardPolicy for TestRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

fn params() -> WorkParams {
    WorkParams {
        genesis_time: G,
        families: vec![
            FamilyParams { family: ProofFamily::Sha256dAuxPow, initial_target: U320::pow2(250), easiest_target: U320::pow2(255) },
            FamilyParams { family: ProofFamily::QuantusQpow, initial_target: U320::pow2(249), easiest_target: U320::pow2(255) },
        ],
        aux_chain_id: CHAIN_ID,
        block_spacing: z0_mining::work::SPACING,
        half_life: z0_mining::work::HALF_LIFE,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        treasury: z0_mining::treasury::TreasuryParams::dev(),
    }
}

fn chain() -> Chain {
    let lp = ChainParams { chain_id: [0x31; 32], protocol_version: 1, validation_tag: [0x42; 32], anchor_window: 100, payment_window: 100 };
    Chain::new(lp, params(), Box::new(RejectProofs), Box::new(TestRewards)).unwrap()
}

fn seal_for(family: usize, commitment: [u8; 32], target: &U320) -> Seal {
    match family {
        SHA => Seal::AuxPow(mine(commitment, CHAIN_ID, target, None, 0)),
        _ => Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(0x51, z0_mining::treasury::TreasuryParams::dev().quantus_rewards_preimage), commitment, &target.to_be_bytes().unwrap(), 1 << 20).expect("qpow")),
    }
}

fn mine_on(c: &mut Chain, parent: [u8; 64], family: usize, tag: u8, time: u64) -> Result<([u8; 64], Submitted), ChainError> {
    // A distinct reward commitment per block (the ledger refuses a commitment already in the
    // note tree; `tag` repeats in long runs).
    let mut reward = [tag; 64];
    reward[..8].copy_from_slice(&time.to_be_bytes());
    reward[8] = family as u8;
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![reward], payments: vec![], reward_openings: vec![] };
    let header = c.template(&parent, family, &b, time)?;
    b.header_commitment = header.commitment();
    let seal = seal_for(family, header.aux_hash(), &header.target_value());
    c.submit(&header, &seal, b, time)
}

/// 20 blocks alternating SHA, QPoW every 60 s; returns the tip.
fn balanced_prefix(c: &mut Chain) -> [u8; 64] {
    let mut tip = c.ledger().genesis_id();
    for i in 1..=20u64 {
        let fam = if i % 2 == 1 { SHA } else { QPOW };
        let (id, how) = mine_on(c, tip, fam, i as u8, G + 60 * i).unwrap();
        assert_eq!(how, Submitted::Extended);
        tip = id;
    }
    tip
}

#[test]
fn both_families_mine_one_chain_at_120s_each() {
    let mut c = chain();
    let tip = balanced_prefix(&mut c);
    assert_eq!(c.tip_family_blocks(), vec![10, 10]);
    assert_eq!(c.ledger().tip_height(), 20);
    // Each family is on its own 120 s schedule. The first SHA block counted one active family
    // (60 s, QPoW had not mined yet), so SHA is 60 s behind its schedule: 2^(60/HALF_LIFE)
    // above its initial target, within 0.03%.
    let next_sha = c.template(&tip, SHA, &BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![] }, G + 1260).unwrap();
    let t = next_sha.target_value();
    assert!(t > U320::pow2(250) && t < U320::pow2(250).checked_add(U320::pow2(239)).unwrap(), "{t:?}");
    assert_eq!(next_sha.family, 0);
}

#[test]
fn seal_must_match_header_family_and_commitment() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[1; 64]], payments: vec![], reward_openings: vec![] };
    let header = c.template(&g, QPOW, &b, G + 60).unwrap();
    b.header_commitment = header.commitment();
    // An AuxPoW seal on a QPoW header.
    let wrong = seal_for(SHA, header.aux_hash(), &header.target_value());
    assert_eq!(c.submit(&header, &wrong, b.clone(), G + 60), Err(ChainError::SealFamilyMismatch));
    // Relabel the header as SHA: commitment changes, so the QPoW seal no longer binds it.
    let good = seal_for(QPOW, header.aux_hash(), &header.target_value());
    let mut relabeled = header.clone();
    relabeled.family = SHA as u8;
    assert!(c.submit(&relabeled, &good, b.clone(), G + 60).is_err());
    // Unknown family index.
    let mut bogus = header.clone();
    bogus.family = 7;
    assert_eq!(c.submit(&bogus, &good, b.clone(), G + 60), Err(ChainError::BadFamily));
    assert_eq!(c.template(&g, 2, &b, G + 60), Err(ChainError::BadFamily));
    // QPoW seal for another header.
    let mut other = header.clone();
    other.time += 1;
    let mut ob = b.clone();
    ob.header_commitment = other.commitment();
    assert_eq!(c.submit(&other, &good, ob, G + 61), Err(ChainError::Qpow(z0_qpow::SealError::CommitmentMismatch)));
    // Seal wire round-trip, then the honest block is accepted.
    assert_eq!(Seal::from_bytes(&good.to_bytes()), Some(good.clone()));
    assert_eq!(c.submit(&header, &good, b, G + 60).unwrap().1, Submitted::Extended);
}

#[test]
fn chain_stays_live_when_one_family_disappears() {
    let mut c = chain();
    let mut tip = balanced_prefix(&mut c);
    let empty = || BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![] };
    // GPUs leave. SHA alone keeps producing blocks every 120 s for 2 half-lives of chain time.
    let start = G + 1200;
    let n = 2 * HALF_LIFE / 120;
    let mut t = start;
    for i in 0..n {
        t = start + 120 * (i + 1);
        tip = mine_on(&mut c, tip, SHA, (i % 250) as u8, t).unwrap().0;
    }
    assert_eq!(c.tip_family_blocks(), vec![10 + n, 10]);
    // SHA stayed on its schedule (target near initial); QPoW got ~4x easier with chain time.
    // QPoW's schedule is anchored at its first block (G + 60), so it is 60 s short of two
    // half-lives behind: just under 2^249 x 4 = 2^251.
    let sha = c.template(&tip, SHA, &empty(), t + 60).unwrap().target_value();
    let qpow = c.template(&tip, QPOW, &empty(), t + 60).unwrap().target_value();
    assert!(sha.bits() == 250 || sha.bits() == 251, "sha target bits {}", sha.bits());
    assert!(qpow > U320::pow2(250).checked_add(U320::pow2(249)).unwrap() && qpow < U320::pow2(251), "qpow target {qpow:?}");
    // The last QPoW block is now outside the 2880-block window: SHA alone spaces for one family.
    assert_eq!(c.tip_active_families(), 1);
    assert_eq!(c.tip_family_spacing(), vec![60, 120]);
    // And a returning GPU block is accepted.
    assert_eq!(mine_on(&mut c, tip, QPOW, 1, t + 60).unwrap().1, Submitted::Extended);
}

#[test]
fn one_family_attacker_needs_more_than_its_share() {
    // Common balanced prefix, then: honest branch adds SHA + QPoW; attacker branch adds only SHA.
    let mut c = chain();
    let p = balanced_prefix(&mut c);
    let (h1, _) = mine_on(&mut c, p, SHA, 201, G + 1260).unwrap();
    let (h2, how) = mine_on(&mut c, h1, QPOW, 202, G + 1320).unwrap();
    assert_eq!(how, Submitted::Extended);
    // Attacker: two SHA blocks (2^250 targets) against one SHA + one QPoW (2^249 target, twice
    // the work). Score: honest (12w)(24w) = 288 w^2 > attacker (13w)(22w) = 286 w^2.
    let (a1, how) = mine_on(&mut c, p, SHA, 101, G + 1260).unwrap();
    assert_eq!(how, Submitted::SideBranch);
    let (a2, how) = mine_on(&mut c, a1, SHA, 102, G + 1380).unwrap();
    assert_eq!(how, Submitted::SideBranch, "two one-family blocks must not beat one block of each family");
    assert_eq!(c.ledger().tip_id(), h2);
    // Enough extra one-family work does win (the rule is a weighting, not a hard requirement).
    let mut tip = a2;
    let mut reorganized = false;
    for k in 0..4u64 {
        let (id, how) = mine_on(&mut c, tip, SHA, 103 + k as u8, G + 1500 + 120 * k).unwrap();
        tip = id;
        if how == Submitted::Reorganized {
            reorganized = true;
            break;
        }
    }
    assert!(reorganized);
    assert_eq!(c.ledger().tip_id(), tip);
}

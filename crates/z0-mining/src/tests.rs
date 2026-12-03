use super::*;
use crate::auxpow::{expected_chain_index, MERGED_MINING_MARKER};
use crate::header::sha256d;
use crate::miner::{coinbase_with_commitment, mine, MergedTree};
use crate::chain::Seal;
use crate::parents::ProofFamily;
use crate::work::{check_time, median_time, FamilyParams, FamilyState, TimeCheck, HALF_LIFE, SPACING};
use z0_ledger::{BlockBody, ChainParams, LedgerError, PaymentProofVerifier, PaymentTx, RewardPolicy};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;

// ---------- arithmetic ----------

#[test]
fn big_roundtrip_and_shifts() {
    let x = U320::from_be_hex("00000000ffb1ffffffffffffffffffffffffffffffffffffffffffffffffffff").unwrap();
    assert_eq!(U320::from_le_bytes(&x.to_le_bytes().unwrap()), x);
    assert_eq!(x.checked_shl(4).unwrap().shr_floor(4), x);
    assert_eq!(U320::pow2(256).to_le_bytes(), None);
    assert_eq!(U320::pow2(319).checked_shl(1), None);
    assert_eq!(U320::from_u64(12).div_floor(U320::from_u64(5)), U320::from_u64(2));
}

#[test]
fn work_score_literals() {
    let max = U320::pow2(256).checked_sub(U320::ONE).unwrap();
    assert_eq!(work(max), U320::ONE);
    assert_eq!(work(U320::pow2(255).checked_sub(U320::ONE).unwrap()), U320::from_u64(2));
    assert_eq!(work(U320::ONE), U320::pow2(255));
    assert_eq!(work(U320::from_u64(2)), U320::pow2(256).div_floor(U320::from_u64(3)));
    // (2^64 - 1) blocks at the maximum score 2^255 stay below 2^319: the sum fits 320 bits.
    let total = U320::pow2(255).checked_mul_u64(u64::MAX).unwrap();
    assert_eq!(total.bits(), 319);
}

#[test]
fn asert_matches_all_66_saved_reference_cases() {
    let text = include_str!("../vectors/asert-cases.txt");
    let mut n = 0;
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (label, reference, spacing, dt, dh, limit, expected) = (f[0], f[1], f[2], f[3], f[4], f[5], f[6]);
        let got = asert(
            U320::from_be_hex(reference).unwrap(),
            dt.parse::<i128>().unwrap(),
            dh.parse::<u64>().unwrap(),
            spacing.parse().unwrap(),
            HALF_LIFE,
            U320::from_be_hex(limit).unwrap(),
        );
        assert_eq!(got, U320::from_be_hex(expected).unwrap(), "case {label}");
        n += 1;
    }
    assert_eq!(n, 66);
}

fn params() -> WorkParams {
    WorkParams {
        genesis_time: 1_800_000_000,
        families: vec![FamilyParams {
            family: ProofFamily::Sha256dAuxPow,
            initial_target: U320::pow2(250),
            easiest_target: U320::pow2(255),
        }],
        aux_chain_id: CHAIN_ID,
        block_spacing: crate::work::SPACING,
        half_life: crate::work::HALF_LIFE,
        future_limit: crate::work::FUTURE_LIMIT,
        treasury: crate::treasury::TreasuryParams::dev(),
    }
}

#[test]
fn asert_is_stable_on_schedule_and_moves_correctly_off_schedule() {
    let p = params();
    let (init, easiest) = (p.families[0].initial_target, p.families[0].easiest_target);
    // A family that mined h blocks on a constant 60 s schedule from genesis.
    let st = |h: u64| [FamilyState { blocks: h, last_height: h, last_time: 0, anchor_time: p.genesis_time, scheduled: SPACING * h }];
    assert_eq!(expected_target(&p, 0, &st(0), p.genesis_time), init);
    for h in [1u64, 2, 100, 10_000] {
        assert_eq!(expected_target(&p, 0, &st(h), p.genesis_time + SPACING * h), init, "height {h}");
    }
    // One half-life behind schedule: target doubles. Ahead: halves.
    let h = 5_000;
    assert_eq!(expected_target(&p, 0, &st(h), p.genesis_time + SPACING * h + HALF_LIFE), U320::pow2(251));
    assert_eq!(expected_target(&p, 0, &st(h), p.genesis_time + SPACING * h - HALF_LIFE), U320::pow2(249));
    // Far behind: clamped at the easiest target.
    assert_eq!(expected_target(&p, 0, &st(h), p.genesis_time + SPACING * h + 100 * HALF_LIFE), easiest);
}

#[test]
fn median_and_time_rules() {
    assert_eq!(median_time(&[5]), 5);
    assert_eq!(median_time(&[1, 9]), 9, "even count uses the upper middle");
    assert_eq!(median_time(&[3, 1, 2, 10, 4, 6, 5, 9, 8, 7, 11]), 6);
    let past = [100, 101, 102];
    assert_eq!(check_time(101, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::NotAfterMedian);
    assert_eq!(check_time(102, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::Ok);
    assert_eq!(check_time(1000 + 7200, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::Ok);
    assert_eq!(check_time(1000 + 7201, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::Deferred);
    assert_eq!(check_time(u64::MAX, &past, u64::MAX - 1, crate::work::FUTURE_LIMIT), TimeCheck::Ok);
}

// ---------- AuxPoW ----------

fn target() -> U320 {
    U320::pow2(250)
}

#[test]
fn auxpow_single_chain_verifies_and_roundtrips() {
    let aux = sha256d(b"child header");
    let pow = mine(aux, CHAIN_ID, &target(), None, 0);
    pow.check(&aux, CHAIN_ID, &target()).unwrap();
    let decoded = AuxPow::from_bytes(&pow.to_bytes()).unwrap();
    assert_eq!(decoded, pow);
    let mut trailing = pow.to_bytes();
    trailing.push(0);
    assert_eq!(AuxPow::from_bytes(&trailing), Err(AuxPowError::Encoding));
}

#[test]
fn auxpow_in_multichain_tree_with_parent_transactions_verifies() {
    let aux = sha256d(b"child header 2");
    let pow = mine(aux, CHAIN_ID, &target(), Some(MergedTree { depth: 3, nonce: 0xDEADBEEF }), 6);
    assert_eq!(pow.chain_branch.len(), 3);
    assert_eq!(pow.coinbase_branch.len(), 3);
    assert_eq!(pow.chain_index, expected_chain_index(0xDEADBEEF, CHAIN_ID, 3));
    pow.check(&aux, CHAIN_ID, &target()).unwrap();
}

#[test]
fn auxpow_rejects_every_tamper() {
    let aux = sha256d(b"child header 3");
    let good = mine(aux, CHAIN_ID, &target(), Some(MergedTree { depth: 2, nonce: 7 }), 3);
    let check = |p: &AuxPow| p.check(&aux, CHAIN_ID, &target());
    assert_eq!(check(&good), Ok(()));

    // Different child header.
    assert_eq!(good.check(&sha256d(b"other"), CHAIN_ID, &target()), Err(AuxPowError::MissingChainRoot));
    // Different chain id: slot derivation differs.
    assert!(good.check(&aux, CHAIN_ID + 1, &target()).is_err());
    // Wrong chain index.
    let mut p = good.clone();
    p.chain_index ^= 1;
    assert!(check(&p).is_err());
    // Tampered chain sibling.
    let mut p = good.clone();
    p.chain_branch[0][0] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::MissingChainRoot));
    // Tampered coinbase sibling.
    let mut p = good.clone();
    p.coinbase_branch[1][5] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::CoinbaseMerkleMismatch));
    // Tampered coinbase byte (changes txid).
    let mut p = good.clone();
    let last = p.coinbase_tx.len() - 1;
    p.coinbase_tx[last] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::CoinbaseMerkleMismatch));
    // Tampered parent header nonce: work no longer below target (overwhelmingly) or same merkle ok.
    let mut p = good.clone();
    p.parent_header[36] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::CoinbaseMerkleMismatch));
    // Harder target than the work achieved.
    assert_eq!(good.check(&aux, CHAIN_ID, &U320::ZERO), Err(AuxPowError::InsufficientWork));
    // Parent carrying our chain id.
    let mut p = good.clone();
    p.parent_header[0..4].copy_from_slice(&(CHAIN_ID << 16).to_le_bytes());
    let pow_ok = U320::from_le_bytes(&sha256d(&p.parent_header)) <= target();
    if pow_ok {
        assert_eq!(check(&p), Err(AuxPowError::ParentHasOurChainId));
    } else {
        assert!(check(&p).is_err());
    }
}

/// Build a full AuxPoW around a hand-made coinbase (for grammar tests).
fn seal_with_coinbase(coinbase_tx: Vec<u8>, chain_index: u32, chain_branch: Vec<[u8; 32]>) -> AuxPow {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    header[36..68].copy_from_slice(&sha256d(&coinbase_tx));
    for n in 0u32.. {
        header[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&sha256d(&header)) <= target() {
            break;
        }
    }
    AuxPow { coinbase_tx, coinbase_branch: vec![], chain_branch, chain_index, parent_header: header }
}

#[test]
fn auxpow_coinbase_grammar() {
    let aux = sha256d(b"grammar");
    // Missing marker.
    let mut cb = coinbase_with_commitment(aux, 1, 0, b"");
    let pos = cb.windows(4).position(|w| w == MERGED_MINING_MARKER).unwrap();
    cb[pos] = 0x00;
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::MissingMarker));
    // Two markers.
    let cb = coinbase_with_commitment(aux, 1, 0, &MERGED_MINING_MARKER);
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::MultipleMarkers));
    // Wrong tree size.
    let cb = coinbase_with_commitment(aux, 2, 0, b"");
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::WrongTreeSize));
    // Root not byte-reversed (internal order) is not accepted.
    let mut reversed_aux = aux;
    reversed_aux.reverse();
    let cb = coinbase_with_commitment(reversed_aux, 1, 0, b"");
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::MissingChainRoot));
    // Witness-serialized coinbase (marker 0x00 0x01 after version).
    let mut cb = coinbase_with_commitment(aux, 1, 0, b"");
    cb.splice(4..4, [0x00, 0x01]);
    assert_eq!(
        seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()),
        Err(AuxPowError::WitnessSerializedCoinbase)
    );
    // Non-null prevout.
    let mut cb = coinbase_with_commitment(aux, 1, 0, b"");
    cb[5] = 1;
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::NotCoinbase));
    // Positive control.
    let cb = coinbase_with_commitment(aux, 1, 0, b"");
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Ok(()));
}

// ---------- chain / fork choice ----------

struct RejectProofs;
impl PaymentProofVerifier for RejectProofs {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in mining tests".into())
    }
}
struct TestRewards;
impl RewardPolicy for TestRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

fn chain() -> Chain {
    let lp = ChainParams { chain_id: [0x31; 32], protocol_version: 1, validation_tag: [0x42; 32], anchor_window: 100, payment_window: 100 };
    Chain::new(lp, params(), Box::new(RejectProofs), Box::new(TestRewards)).unwrap()
}

fn body(tag: u8) -> BlockBody {
    BlockBody { header_commitment: [0; 64], reward_outputs: vec![[tag; 64]], payments: vec![], reward_openings: vec![] }
}

/// Template, seal and submit one block on `parent` at `time`.
fn mine_on(c: &mut Chain, parent: [u8; 64], tag: u8, time: u64) -> Result<([u8; 64], Submitted), ChainError> {
    let mut b = body(tag);
    let header = c.template(&parent, 0, &b, time)?;
    b.header_commitment = header.commitment();
    let pow = mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0);
    c.submit(&header, &Seal::AuxPow(pow), b, time)
}

#[test]
fn mines_a_chain_on_schedule() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let mut tip = g;
    for h in 1..=20u64 {
        let (id, how) = mine_on(&mut c, tip, h as u8, params().genesis_time + 60 * h).unwrap();
        assert_eq!(how, Submitted::Extended);
        tip = id;
    }
    assert_eq!(c.ledger().tip_height(), 20);
    assert_eq!(c.ledger().note_count(), 20);
    assert_eq!(c.tip_work(), work(params().families[0].initial_target).checked_mul_u64(20).unwrap());
}

#[test]
fn header_rules_are_enforced() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t0 = params().genesis_time;
    let mut b = body(1);
    let good = c.template(&g, 0, &b, t0 + 60).unwrap();
    b.header_commitment = good.commitment();
    let pow = Seal::AuxPow(mine(good.aux_hash(), CHAIN_ID, &good.target_value(), None, 0));

    // Claimed easier target: rejected even with valid work for it.
    let mut easy = good.clone();
    easy.target = params().families[0].easiest_target.to_le_bytes().unwrap();
    let mut eb = body(1);
    eb.header_commitment = easy.commitment();
    let easy_pow = Seal::AuxPow(mine(easy.aux_hash(), CHAIN_ID, &easy.target_value(), None, 0));
    assert_eq!(c.submit(&easy, &easy_pow, eb, t0 + 60), Err(ChainError::WrongTarget));

    // Seal for a different header.
    let mut other = good.clone();
    other.time += 1;
    let mut ob = body(1);
    ob.header_commitment = other.commitment();
    assert_eq!(c.submit(&other, &pow, ob, t0 + 60), Err(ChainError::AuxPow(AuxPowError::MissingChainRoot)));

    // Time not after median (genesis time).
    let mut early = good.clone();
    early.time = t0;
    assert!(matches!(c.submit(&early, &pow, b.clone(), t0), Err(ChainError::TimeNotAfterMedian)));

    // Too far in the future for the local clock: deferred, then accepted once the clock catches up.
    assert_eq!(c.submit(&good, &pow, b.clone(), t0 + 60 - 7201), Err(ChainError::Deferred));

    // Body that does not match the header.
    let mut wrong_body = body(2);
    wrong_body.header_commitment = good.commitment();
    assert_eq!(c.submit(&good, &pow, wrong_body, t0 + 60), Err(ChainError::BodyRootMismatch));

    // Wrong height.
    let mut tall = good.clone();
    tall.height = 2;
    assert_eq!(c.submit(&tall, &pow, b.clone(), t0 + 60), Err(ChainError::BadHeight));

    assert_eq!(c.submit(&good, &pow, b, t0 + 60).unwrap().1, Submitted::Extended);
}

/// The body root commits to the reward openings and to every payment's reference
/// height, so a sealed header fits exactly one body. Re-encoding the openings (a full opening
/// against a by-handle one) or moving a payment's reference height under the same header and
/// seal is refused before the ledger sees it.
#[test]
fn reward_openings_and_reference_heights_are_bound_by_the_header() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t0 = params().genesis_time;
    let payment = PaymentTx { statement: vec![1], proof: vec![2], reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE };
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[1; 64]], payments: vec![payment], reward_openings: vec![vec![0xA1; 40]] };
    let header = c.template(&g, 0, &b, t0 + 60).unwrap();
    b.header_commitment = header.commitment();
    let pow = Seal::AuxPow(mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0));

    let mut swapped = b.clone();
    swapped.reward_openings = vec![vec![0xB2; 24]];
    assert_ne!(crate::header::body_root(&swapped), header.body_root);
    assert_eq!(c.submit(&header, &pow, swapped, t0 + 60), Err(ChainError::BodyRootMismatch));

    let mut dropped = b.clone();
    dropped.reward_openings.clear();
    assert_eq!(c.submit(&header, &pow, dropped, t0 + 60), Err(ChainError::BodyRootMismatch));

    let mut moved = b.clone();
    moved.payments[0].reference_height = 1;
    assert_ne!(crate::header::body_root(&moved), header.body_root);
    assert_eq!(c.submit(&header, &pow, moved, t0 + 60), Err(ChainError::BodyRootMismatch));

    // The body the header was made for passes the header checks and reaches the ledger
    // (which refuses its dummy payment statement).
    assert_eq!(crate::header::body_root(&b), header.body_root);
    assert!(matches!(c.submit(&header, &pow, b, t0 + 60), Err(ChainError::Ledger(_))));
}

#[test]
fn fork_choice_needs_strictly_more_work_and_respects_finality() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t = |h: u64| params().genesis_time + 60 * h;
    let (a1, _) = mine_on(&mut c, g, 1, t(1)).unwrap();
    let (a2, _) = mine_on(&mut c, a1, 2, t(2)).unwrap();
    // Competing block at the same height, equal work: tip stays.
    let (b2, how) = mine_on(&mut c, a1, 102, t(2)).unwrap();
    assert_eq!(how, Submitted::SideBranch);
    assert_eq!(c.ledger().tip_id(), a2);
    assert_eq!(c.cumulative_work(&a2), c.cumulative_work(&b2));
    // Extending the side branch: strictly more work, reorganize.
    let (b3, how) = mine_on(&mut c, b2, 103, t(3)).unwrap();
    assert_eq!(how, Submitted::Reorganized);
    assert_eq!(c.ledger().tip_id(), b3);
    // Finalize height 3; a heavier branch forking at height 1 can no longer win.
    c.finalize(3).unwrap();
    // a2 lost at height 2 <= finalized: building on it is refused by the ledger, whatever its work.
    let r = mine_on(&mut c, a2, 3, t(3));
    assert!(matches!(r, Err(ChainError::Ledger(LedgerError::UnknownParent | LedgerError::AtOrBelowFinalized))), "{r:?}");
    assert_eq!(c.ledger().tip_id(), b3);
}

#[test]
fn heavier_branch_with_invalid_body_is_rejected_and_tip_kept() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t = |h: u64| params().genesis_time + 60 * h;
    let (a1, _) = mine_on(&mut c, g, 1, t(1)).unwrap();
    let (a2, _) = mine_on(&mut c, a1, 2, t(2)).unwrap();
    let digest = c.ledger().state_digest();
    // Side block with a garbage payment: valid header and work, invalid body.
    let mut bad = BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![PaymentTx { statement: vec![1], proof: vec![], reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE }], reward_openings: vec![] };
    let header = c.template(&a1, 0, &bad, t(2)).unwrap();
    bad.header_commitment = header.commitment();
    let pow = mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0);
    let (b2, how) = c.submit(&header, &Seal::AuxPow(pow), bad, t(2)).unwrap();
    assert_eq!(how, Submitted::SideBranch);
    // Heavier extension of the bad branch: reorg attempted, rejected, tip unchanged.
    let (_, how) = mine_on(&mut c, b2, 103, t(3)).unwrap();
    assert!(matches!(how, Submitted::ReorgRejected(LedgerError::Payment { .. })), "{how:?}");
    assert_eq!(c.ledger().tip_id(), a2);
    assert_eq!(c.ledger().state_digest(), digest);
}

#[test]
fn difficulty_adjusts_when_blocks_are_slow() {
    let mut c = chain();
    let mut tip = c.ledger().genesis_id();
    let t0 = params().genesis_time;
    // Ten blocks each 600 s apart (10x slower than target): target must rise above initial.
    for h in 1..=10u64 {
        tip = mine_on(&mut c, tip, h as u8, t0 + 600 * h).unwrap().0;
    }
    let next = c.template(&tip, 0, &body(99), t0 + 6060).unwrap();
    assert!(next.target_value() > params().families[0].initial_target);
}

#[test]
fn the_future_limit_is_a_parameter() {
    use crate::work::MAINNET_FUTURE_LIMIT;
    let past = [100, 101, 102];
    assert_eq!(check_time(1000 + 900, &past, 1000, MAINNET_FUTURE_LIMIT), TimeCheck::Ok);
    assert_eq!(check_time(1000 + 901, &past, 1000, MAINNET_FUTURE_LIMIT), TimeCheck::Deferred);
}

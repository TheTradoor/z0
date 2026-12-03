//! Parent-chain library tests: eCash-shaped coinbases verify under the unchanged AuxPoW checker.
use z0_mining::auxpow::AuxPowError;
use z0_mining::header::sha256d;
use z0_mining::miner::{mine_with, MergedTree};
use z0_mining::parents::{self, build_coinbase, push_script_num, CoinbaseError, ProofFamily, ECASH, QUANTUS};
use z0_mining::U320;

const CHAIN_ID: u32 = 0x7A30;

fn easy() -> U320 {
    U320::pow2(255)
}

fn ecash_outputs() -> Vec<(u64, Vec<u8>)> {
    // Pool payout, miner fund (P2SH) and staking reward winner: shapes only, values illustrative.
    vec![
        (58, vec![0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac]),
        (32, [vec![0xa9, 0x14], vec![0xAA; 20], vec![0x87]].concat()),
        (10, [vec![0x76, 0xa9, 0x14], vec![0xBB; 20], vec![0x88, 0xac]].concat()),
    ]
}

#[test]
fn registry_lists_ecash_quantus_litecoin_and_all_three_families_are_verifiable() {
    assert_eq!(parents::parent("xec"), Some(&ECASH));
    assert_eq!(parents::parent("qtc"), Some(&QUANTUS));
    assert_eq!(parents::parent("btc"), None);
    assert_eq!(
        parents::active_families(),
        vec![ProofFamily::Sha256dAuxPow, ProofFamily::QuantusQpow, ProofFamily::ScryptAuxPow]
    );
    assert_eq!(parents::parent("ltc").map(|p| p.family), Some(ProofFamily::ScryptAuxPow));
}

#[test]
fn bip34_height_push_matches_cscript_encoding() {
    let enc = |n| {
        let mut v = Vec::new();
        push_script_num(&mut v, n);
        v
    };
    assert_eq!(enc(0), vec![0x00]);
    assert_eq!(enc(16), vec![0x60]);
    assert_eq!(enc(17), vec![0x01, 0x11]);
    assert_eq!(enc(128), vec![0x02, 0x80, 0x00]);
    assert_eq!(enc(935_000), vec![0x03, 0x58, 0x44, 0x0e]);
}

#[test]
fn ecash_coinbase_meets_parent_rules_and_verifies() {
    let aux_hash = sha256d(b"z0 child header");
    let height = 935_000;
    let auxpow = mine_with(aux_hash, CHAIN_ID, &easy(), Some(MergedTree { depth: 3, nonce: 7 }), 5, |root, size, nonce| {
        build_coinbase(&ECASH, height, root, size, nonce, &ecash_outputs(), b"/z0-pool/").unwrap()
    });
    let cb = &auxpow.coinbase_tx;
    assert!(cb.len() >= 100, "eCash min tx size");
    assert_eq!(&cb[0..4], &2u32.to_le_bytes(), "tx version 2");
    let script_len = cb[41] as usize;
    assert!(script_len <= 100);
    assert_eq!(&cb[42..46], &[0x03, 0x58, 0x44, 0x0e], "BIP34 height first");
    assert_eq!(auxpow.check(&aux_hash, CHAIN_ID, &easy()), Ok(()));
    // A different child header is not covered.
    assert_eq!(auxpow.check(&sha256d(b"other"), CHAIN_ID, &easy()), Err(AuxPowError::MissingChainRoot));
}

#[test]
fn minimal_coinbase_still_meets_min_size_and_verifies() {
    let aux_hash = sha256d(b"pad");
    let auxpow = mine_with(aux_hash, CHAIN_ID, &easy(), None, 0, |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(1, vec![0x51])], b"").unwrap()
    });
    assert!(auxpow.coinbase_tx.len() >= 100);
    assert_eq!(auxpow.check(&aux_hash, CHAIN_ID, &easy()), Ok(()));
}

#[test]
fn oversized_script_and_non_sha_parents_are_refused() {
    assert_eq!(
        build_coinbase(&ECASH, 1, [0; 32], 1, 0, &[], &[0u8; 80]),
        Err(CoinbaseError::ScriptSigTooLong)
    );
    assert_eq!(build_coinbase(&QUANTUS, 1, [0; 32], 1, 0, &[], b""), Err(CoinbaseError::NotSha256dParent));
}

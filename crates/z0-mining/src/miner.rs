//! Reference CPU miner for regtest/tests. Builds a standard merged-mining parent coinbase and an
//! 80-byte Bitcoin-format parent header and grinds the header nonce until SHA256d <= target.

use crate::auxpow::{expected_chain_index, merkle_root, AuxPow, PowHash, MERGED_MINING_MARKER};
use crate::big::U320;
use crate::header::sha256d;

/// Other chains sharing the merged-mining tree (their slot hashes), for multi-chain tests.
pub struct MergedTree {
    pub depth: u32,
    pub nonce: u32,
}

/// Build a legacy coinbase whose scriptSig carries `marker || reversed root || size || nonce`.
pub fn coinbase_with_commitment(chain_root: [u8; 32], size: u32, nonce: u32, extra: &[u8]) -> Vec<u8> {
    let mut script = vec![0x03, 0x01, 0x00, 0x00]; // height-style push
    script.extend_from_slice(&MERGED_MINING_MARKER);
    let mut reversed = chain_root;
    reversed.reverse();
    script.extend_from_slice(&reversed);
    script.extend_from_slice(&size.to_le_bytes());
    script.extend_from_slice(&nonce.to_le_bytes());
    script.extend_from_slice(extra);
    assert!(script.len() <= 100);
    let mut tx = Vec::new();
    tx.extend_from_slice(&1u32.to_le_bytes()); // version
    tx.push(1); // one input
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(script.len() as u8);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]); // sequence
    // Regtest payout: everything to the DEV treasury (SOAP rule).
    let treasury = crate::treasury::TreasuryParams::dev().sha256d_script;
    tx.push(1); // one output
    tx.extend_from_slice(&100u64.to_le_bytes());
    tx.push(treasury.len() as u8);
    tx.extend_from_slice(&treasury);
    tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
    tx
}

/// Mine an AuxPoW for `aux_hash`. With `tree`, z0 sits at its derived slot among other chains
/// (sibling slots filled with deterministic dummy hashes); `parent_txs` adds siblings to the
/// parent transaction tree so the coinbase branch is non-empty.
pub fn mine(aux_hash: [u8; 32], chain_id: u32, target: &U320, tree: Option<MergedTree>, parent_txs: usize) -> AuxPow {
    mine_with(aux_hash, chain_id, target, tree, parent_txs, |root, size, nonce| {
        coinbase_with_commitment(root, size, nonce, b"z0-regtest")
    })
}

/// As `mine`, with the parent coinbase built by `make_coinbase(chain_root, tree_size, tree_nonce)`
/// (e.g. `parents::build_coinbase` for a specific parent coin).
pub fn mine_with(
    aux_hash: [u8; 32],
    chain_id: u32,
    target: &U320,
    tree: Option<MergedTree>,
    parent_txs: usize,
    make_coinbase: impl Fn([u8; 32], u32, u32) -> Vec<u8>,
) -> AuxPow {
    mine_with_pow(aux_hash, chain_id, target, tree, parent_txs, PowHash::Sha256d, make_coinbase)
}

/// As `mine_with`, grinding the parent header with `pow` (SHA256d or scrypt).
pub fn mine_with_pow(
    aux_hash: [u8; 32],
    chain_id: u32,
    target: &U320,
    tree: Option<MergedTree>,
    parent_txs: usize,
    pow: PowHash,
    make_coinbase: impl Fn([u8; 32], u32, u32) -> Vec<u8>,
) -> AuxPow {
    let (depth, nonce) = tree.map(|t| (t.depth, t.nonce)).unwrap_or((0, 0));
    let index = expected_chain_index(nonce, chain_id, depth);
    let chain_branch: Vec<[u8; 32]> = (0..depth).map(|l| sha256d(&[0xC0, l as u8])).collect();
    let chain_root = merkle_root(aux_hash, &chain_branch, index);
    let coinbase_tx = make_coinbase(chain_root, 1u32 << depth, nonce);
    // Parent tx tree: coinbase at index 0, then `parent_txs` dummy txids, Bitcoin odd duplication.
    let mut leaves = vec![sha256d(&coinbase_tx)];
    leaves.extend((0..parent_txs).map(|i| sha256d(&(i as u64).to_le_bytes())));
    let mut coinbase_branch = Vec::new();
    let mut layer = leaves;
    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            layer.push(*layer.last().unwrap());
        }
        coinbase_branch.push(layer[1]);
        layer = layer
            .chunks(2)
            .map(|p| {
                let mut b = [0u8; 64];
                b[..32].copy_from_slice(&p[0]);
                b[32..].copy_from_slice(&p[1]);
                sha256d(&b)
            })
            .collect();
    }
    let merkle = layer[0];
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    header[36..68].copy_from_slice(&merkle);
    header[68..72].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    header[72..76].copy_from_slice(&0x207f_ffffu32.to_le_bytes());
    for n in 0u32.. {
        header[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&pow.hash(&header)) <= *target {
            break;
        }
    }
    AuxPow { coinbase_tx, coinbase_branch, chain_branch, chain_index: index, parent_header: header }
}

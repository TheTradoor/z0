//! Known merged-mining attacks against the z0 seal rule (`AuxPow::check_with`): one parent
//! proof used for two z0 headers, two commitments in one coinbase, a proof made for another
//! chain id, tree size games, and a real Dogecoin AuxPoW replayed as a z0 seal.
mod parent_fixtures;

use z0_mining::auxpow::{expected_chain_index, merkle_root, AuxPow, AuxPowError, PowHash, MERGED_MINING_MARKER};
use z0_mining::btc::{Block, BlockFormat};
use z0_mining::header::sha256d;
use z0_mining::relay::parse_namecoin_auxpow;
use z0_mining::U320;

const Z0_ID: u32 = 0x7A30;
const DOGE_ID: u32 = 0x62;

fn easy() -> U320 {
    U320::pow2(255)
}

/// A full merged-mining tree of 2^depth slots; empty slots hold a filler hash.
struct Tree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl Tree {
    fn new(depth: u32, leaves: &[(u32, [u8; 32])]) -> Self {
        let mut level = vec![[0xEE; 32]; 1 << depth];
        for (slot, hash) in leaves {
            level[*slot as usize] = *hash;
        }
        let mut levels = vec![level];
        while levels.last().unwrap().len() > 1 {
            let next = levels.last().unwrap().chunks(2).map(|p| sha256d(&[p[0], p[1]].concat())).collect();
            levels.push(next);
        }
        Self { levels }
    }

    fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    fn branch(&self, slot: u32) -> Vec<[u8; 32]> {
        (0..self.levels.len() - 1).map(|d| self.levels[d][((slot >> d) ^ 1) as usize]).collect()
    }
}

/// `marker | reversed root | size | nonce`.
fn commitment(root: [u8; 32], size: u32, nonce: u32) -> Vec<u8> {
    let mut r = root;
    r.reverse();
    [&MERGED_MINING_MARKER[..], &r, &size.to_le_bytes(), &nonce.to_le_bytes()].concat()
}

/// A parent block of one transaction whose coinbase scriptSig is `script`, worked to `easy()`.
fn parent(script: &[u8], version: u32) -> (Vec<u8>, [u8; 80]) {
    let mut tx = vec![2, 0, 0, 0, 1];
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(script.len() as u8);
    tx.extend_from_slice(script);
    tx.extend_from_slice(&[0xff; 4]);
    tx.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0x51]);
    tx.extend_from_slice(&[0; 4]);
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&version.to_le_bytes());
    header[36..68].copy_from_slice(&sha256d(&tx));
    for n in 0u32.. {
        header[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&sha256d(&header)) <= easy() {
            break;
        }
    }
    (tx, header)
}

fn seal(coinbase_tx: &[u8], parent_header: [u8; 80], tree: &Tree, slot: u32) -> AuxPow {
    AuxPow { coinbase_tx: coinbase_tx.to_vec(), coinbase_branch: vec![], chain_branch: tree.branch(slot), chain_index: slot, parent_header }
}

/// A nonce for which the two chain ids get different slots in a tree of 2^depth.
fn nonce_with_distinct_slots(depth: u32) -> u32 {
    (0..).find(|n| expected_chain_index(*n, Z0_ID, depth) != expected_chain_index(*n, DOGE_ID, depth)).unwrap()
}

#[test]
fn one_parent_proof_seals_one_z0_header() {
    // Two z0 headers (say two heights) in one tree: only the one in z0's derived slot counts.
    let (a, b) = (sha256d(b"z0 header at height 10"), sha256d(b"z0 header at height 11"));
    let depth = 3;
    let nonce = 7;
    let slot = expected_chain_index(nonce, Z0_ID, depth);
    let other = (slot + 1) % 8;
    let tree = Tree::new(depth, &[(slot, a), (other, b)]);
    let (tx, header) = parent(&[&[0x01, 0x2a][..], &commitment(tree.root(), 8, nonce)].concat(), 0x2000_0000);

    assert_eq!(seal(&tx, header, &tree, slot).check(&a, Z0_ID, &easy()), Ok(()));
    assert_eq!(seal(&tx, header, &tree, other).check(&b, Z0_ID, &easy()), Err(AuxPowError::WrongChainIndex));
    // Claiming the right slot for the second header does not reach the committed root.
    let mut forged = seal(&tx, header, &tree, other);
    forged.chain_index = slot;
    assert_eq!(forged.check(&b, Z0_ID, &easy()), Err(AuxPowError::MissingChainRoot));
    assert_eq!(seal(&tx, header, &tree, slot).check(&b, Z0_ID, &easy()), Err(AuxPowError::MissingChainRoot));
    // The same work is not a seal of the other AuxPoW family either: the family byte is in the
    // header, so the aux hash differs.
    assert_eq!(seal(&tx, header, &tree, slot).check_with(&a, Z0_ID, &easy(), PowHash::Sha256d), Ok(()));
    assert_eq!(seal(&tx, header, &tree, slot).check_with(&b, Z0_ID, &easy(), PowHash::Scrypt), Err(AuxPowError::MissingChainRoot));
}

#[test]
fn two_commitments_in_one_coinbase_are_refused() {
    let (a, b) = (sha256d(b"first"), sha256d(b"second"));
    let (ta, tb) = (Tree::new(0, &[(0, a)]), Tree::new(0, &[(0, b)]));
    // Two marked commitments.
    let script = [&[0x01, 0x2a][..], &commitment(ta.root(), 1, 0), &commitment(tb.root(), 1, 0)].concat();
    let (tx, header) = parent(&script, 0x2000_0000);
    assert_eq!(seal(&tx, header, &ta, 0).check(&a, Z0_ID, &easy()), Err(AuxPowError::MultipleMarkers));
    assert_eq!(seal(&tx, header, &tb, 0).check(&b, Z0_ID, &easy()), Err(AuxPowError::MultipleMarkers));
    // One marked and one in the old markerless form: only the marked one is read.
    let script = [&[0x01, 0x2a][..], &commitment(ta.root(), 1, 0), &commitment(tb.root(), 1, 0)[4..]].concat();
    let (tx, header) = parent(&script, 0x2000_0000);
    assert_eq!(seal(&tx, header, &ta, 0).check(&a, Z0_ID, &easy()), Ok(()));
    assert_eq!(seal(&tx, header, &tb, 0).check(&b, Z0_ID, &easy()), Err(AuxPowError::MissingChainRoot));
    // Markerless first, marked second: the same.
    let script = [&commitment(tb.root(), 1, 0)[4..], &commitment(ta.root(), 1, 0)].concat();
    let (tx, header) = parent(&script, 0x2000_0000);
    assert_eq!(seal(&tx, header, &ta, 0).check(&a, Z0_ID, &easy()), Ok(()));
    assert_eq!(seal(&tx, header, &tb, 0).check(&b, Z0_ID, &easy()), Err(AuxPowError::MissingChainRoot));
    // The markerless form alone is not a z0 seal.
    let (tx, header) = parent(&commitment(tb.root(), 1, 0)[4..], 0x2000_0000);
    assert_eq!(seal(&tx, header, &tb, 0).check(&b, Z0_ID, &easy()), Err(AuxPowError::MissingMarker));
}

#[test]
fn a_proof_is_bound_to_its_chain_id() {
    let depth = 4;
    let nonce = nonce_with_distinct_slots(depth);
    let (z0_slot, doge_slot) = (expected_chain_index(nonce, Z0_ID, depth), expected_chain_index(nonce, DOGE_ID, depth));
    let (z0, doge) = (sha256d(b"z0 header"), sha256d(b"dogecoin header"));
    let tree = Tree::new(depth, &[(z0_slot, z0), (doge_slot, doge)]);
    let (tx, header) = parent(&[&[0x01, 0x2a][..], &commitment(tree.root(), 16, nonce)].concat(), 0x2000_0000);
    // Each chain's hash verifies in its own slot under its own id, and nowhere else.
    assert_eq!(seal(&tx, header, &tree, z0_slot).check(&z0, Z0_ID, &easy()), Ok(()));
    assert_eq!(seal(&tx, header, &tree, doge_slot).check(&doge, DOGE_ID, &easy()), Ok(()));
    assert_eq!(seal(&tx, header, &tree, doge_slot).check(&doge, Z0_ID, &easy()), Err(AuxPowError::WrongChainIndex));
    assert_eq!(seal(&tx, header, &tree, z0_slot).check(&z0, DOGE_ID, &easy()), Err(AuxPowError::WrongChainIndex));
    // A z0 block cannot be its own parent chain's block: the parent version may not carry z0's id.
    let (tx, header) = parent(&[&[0x01, 0x2a][..], &commitment(tree.root(), 16, nonce)].concat(), Z0_ID << 16 | 4);
    assert_eq!(seal(&tx, header, &tree, z0_slot).check(&z0, Z0_ID, &easy()), Err(AuxPowError::ParentHasOurChainId));
}

#[test]
fn tree_size_and_depth_cannot_be_bent() {
    let depth = 2;
    let nonce = 3;
    let slot = expected_chain_index(nonce, Z0_ID, depth);
    let a = sha256d(b"z0 header");
    let tree = Tree::new(depth, &[(slot, a)]);
    let (tx, header) = parent(&[&[0x01, 0x2a][..], &commitment(tree.root(), 4, nonce)].concat(), 0x2000_0000);
    let good = seal(&tx, header, &tree, slot);
    assert_eq!(good.check(&a, Z0_ID, &easy()), Ok(()));
    // An inner node offered as the leaf with a shorter branch: the size no longer matches.
    let inner = tree.levels[1][(slot >> 1) as usize];
    let mut short = good.clone();
    short.chain_branch.remove(0);
    short.chain_index = slot >> 1;
    assert_eq!(short.check(&inner, Z0_ID, &easy()), Err(AuxPowError::WrongTreeSize));
    // An index outside the tree, also one that aliases the slot in its low bits.
    let mut out = good.clone();
    out.chain_index = slot + 4;
    assert_eq!(out.check(&a, Z0_ID, &easy()), Err(AuxPowError::WrongChainIndex));
    // Branches over the caps.
    let mut deep = good.clone();
    deep.chain_branch = vec![[0; 32]; 31];
    assert_eq!(deep.check(&a, Z0_ID, &easy()), Err(AuxPowError::Limits));
    let mut wide = good.clone();
    wide.coinbase_branch = vec![[0; 32]; 33];
    assert_eq!(wide.check(&a, Z0_ID, &easy()), Err(AuxPowError::Limits));
    // The coinbase must be the leftmost leaf: a branch that places it elsewhere changes the root.
    let mut moved = good.clone();
    moved.coinbase_branch = vec![[0x11; 32]];
    assert_eq!(moved.check(&a, Z0_ID, &easy()), Err(AuxPowError::CoinbaseMerkleMismatch));
}

#[test]
fn a_real_dogecoin_auxpow_is_not_a_z0_seal() {
    // Dogecoin 6485093: slot 56 of a 256-slot tree under chain id 0x62, nonce 0.
    let block = Block::from_bytes(BlockFormat::Dogecoin, &parent_fixtures::bytes("block", "doge", 6_485_093)).unwrap();
    let (aux, _) = parse_namecoin_auxpow(block.auxpow.as_ref().unwrap()).unwrap();
    let doge_hash = block.hash();
    let target = U320::pow2(256).checked_sub(U320::ONE).unwrap();
    assert_eq!(aux.check_native(&doge_hash, DOGE_ID, &target, PowHash::Scrypt), Ok(()));
    assert_eq!(expected_chain_index(0, DOGE_ID, 8), 56);
    assert_ne!(expected_chain_index(0, Z0_ID, 8), 56);
    // As a seal of a z0 header: that header is not in the tree.
    assert_eq!(aux.check_with(&sha256d(b"z0 header"), Z0_ID, &target, PowHash::Scrypt), Err(AuxPowError::MissingChainRoot));
    // Passing the Dogecoin header hash off as a z0 header hash: the slot is Dogecoin's, not z0's.
    assert_eq!(aux.check_with(&doge_hash, Z0_ID, &target, PowHash::Scrypt), Err(AuxPowError::WrongChainIndex));
    // The chain root is where the proof says, and only there.
    assert_eq!(merkle_root(doge_hash, &aux.chain_branch, 56), z0_mining::auxpow::merged_mining_commitment(&aux.coinbase_tx).unwrap().0);
}

//! Witness paths in the ledger's two trees, for wallets building a payment witness.
//!
//! The ledger itself keeps only frontiers (`CommitmentFrontier`, `OriginFrontier`): enough to
//! extend the trees and know their roots, not to prove a leaf. A node that also keeps the leaves
//! in order (it has every block body) can rebuild any path with these functions. They use
//! exactly the conventions of `z0-relation` (note tree: `merkle_leaf` / `merkle_parent`,
//! empty leaf = leaf hash of a zero commitment; origin tree: framed SHA3-512 with the origin
//! node/empty domains, level-tagged parents), checked against the frontiers' roots in the tests
//! below and, by callers, against the root the ledger recorded for the snapshot.
//!
//! Cost: O(n) hashes for a tree of n leaves (each level is rebuilt once). Fine for the dev; a
//! production node would cache subtree roots.

use sha3::{Digest, Sha3_512};
use z0_relation::{merkle_leaf, merkle_parent, ChainId, Digest64, FRONTIER_DEPTH, ORIGIN_BINDING_VERSION, ORIGIN_DEPTH};

/// Siblings from the leaf level up, and the root, of leaf `index` in the depth-`DEPTH` tree whose
/// first `leaves.len()` leaves are `leaves` (already leaf-hashed) and whose other leaves are
/// `empty[0]`. `empty[l]` is the root of an empty subtree of height `l`.
fn path<const DEPTH: usize>(
    leaves: &[Digest64],
    index: usize,
    empty: &[Digest64; DEPTH],
    empty_top: Digest64,
    parent: impl Fn(usize, &Digest64, &Digest64) -> Digest64,
) -> Option<(Digest64, Vec<Digest64>)> {
    if index >= leaves.len() || (leaves.len() as u128) > (1u128 << DEPTH) {
        return None;
    }
    let mut layer: Vec<Digest64> = leaves.to_vec();
    let mut siblings = Vec::with_capacity(DEPTH);
    let mut i = index;
    for (level, e) in empty.iter().enumerate() {
        siblings.push(*layer.get(i ^ 1).unwrap_or(e));
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for k in 0..layer.len().div_ceil(2) {
            next.push(parent(level, &layer[2 * k], layer.get(2 * k + 1).unwrap_or(e)));
        }
        layer = next;
        i >>= 1;
    }
    let root = layer.first().copied().unwrap_or(empty_top);
    Some((root, siblings))
}

/// Membership path of the note commitment at `index` in the note tree holding `commitments`
/// (in ledger order). Returns (root, 32 siblings); `None` if `index` is out of range.
pub fn note_path(chain: &ChainId, commitments: &[Digest64], index: usize) -> Option<(Digest64, Vec<Digest64>)> {
    let mut empty = [[0u8; 64]; FRONTIER_DEPTH];
    empty[0] = merkle_leaf(chain, &[0; 64]);
    for l in 1..FRONTIER_DEPTH {
        empty[l] = merkle_parent(chain, &empty[l - 1], &empty[l - 1]);
    }
    let top = merkle_parent(chain, &empty[FRONTIER_DEPTH - 1], &empty[FRONTIER_DEPTH - 1]);
    let leaves: Vec<Digest64> = commitments.iter().map(|c| merkle_leaf(chain, c)).collect();
    path::<FRONTIER_DEPTH>(&leaves, index, &empty, top, |_, l, r| merkle_parent(chain, l, r))
}

fn framed(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut h = Sha3_512::new();
    for f in std::iter::once(domain).chain(fields.iter().copied()) {
        h.update((f.len() as u32).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

fn origin_parent(chain: &ChainId, level: usize, l: &Digest64, r: &Digest64) -> Digest64 {
    framed(
        b"z0.relation.origin-node.v1",
        &[&ORIGIN_BINDING_VERSION.to_be_bytes(), chain, &(level as u16).to_be_bytes(), l, r],
    )
}

/// Inclusion path of the origin record at `index` in the origin tree whose leaves are
/// `record_commitments` (`OriginRecord::commitment()`, in ledger order). Returns
/// (root, 32 siblings); `None` if `index` is out of range.
pub fn origin_path(chain: &ChainId, record_commitments: &[Digest64], index: usize) -> Option<(Digest64, Vec<Digest64>)> {
    let mut empty = [[0u8; 64]; ORIGIN_DEPTH];
    empty[0] = framed(b"z0.relation.origin-empty.v1", &[&ORIGIN_BINDING_VERSION.to_be_bytes(), chain]);
    for l in 1..ORIGIN_DEPTH {
        empty[l] = origin_parent(chain, l - 1, &empty[l - 1], &empty[l - 1]);
    }
    let top = origin_parent(chain, ORIGIN_DEPTH - 1, &empty[ORIGIN_DEPTH - 1], &empty[ORIGIN_DEPTH - 1]);
    path::<ORIGIN_DEPTH>(record_commitments, index, &empty, top, |level, l, r| origin_parent(chain, level, l, r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_relation::{CommitmentFrontier, MerklePath, OriginFrontier, OriginKindClaim, OriginRecord};

    const CHAIN: ChainId = [7; 32];

    fn commitment(i: u64) -> Digest64 {
        let mut c = [0x33; 64];
        c[..8].copy_from_slice(&i.to_be_bytes());
        c
    }

    #[test]
    fn note_paths_match_the_frontier_root() {
        let mut frontier = CommitmentFrontier::new(CHAIN);
        let mut all = Vec::new();
        for n in [1usize, 2, 3, 5, 8, 13] {
            while all.len() < n {
                let c = commitment(all.len() as u64);
                frontier.append_batch(&[c]).unwrap();
                all.push(c);
            }
            for i in 0..n {
                let (root, siblings) = note_path(&CHAIN, &all, i).unwrap();
                assert_eq!(root, frontier.snapshot().root(), "n={n} i={i}");
                assert_eq!(siblings.len(), FRONTIER_DEPTH);
                let p = MerklePath::new(i as u64, siblings).unwrap();
                assert_eq!(p.root(&CHAIN, &all[i]), root);
                p.check_frontier_membership(&frontier.snapshot(), &all[i]).unwrap();
            }
            assert!(note_path(&CHAIN, &all, n).is_none());
        }
    }

    #[test]
    fn origin_paths_match_the_frontier_root() {
        let mut frontier = OriginFrontier::new(CHAIN);
        let mut records = Vec::new();
        for i in 0..11u64 {
            let kind = if i % 3 == 0 { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
            let r = OriginRecord::new(CHAIN, commitment(i), 2, 1, [9; 32], i + 1, kind);
            frontier.append_batch(&[OriginRecord::new(CHAIN, commitment(i), 2, 1, [9; 32], i + 1, kind)]).unwrap();
            records.push(r.commitment());
            let snapshot = frontier.snapshot();
            for j in 0..records.len() {
                let (root, siblings) = origin_path(&CHAIN, &records, j).unwrap();
                assert_eq!(root, snapshot.root(), "n={} j={j}", records.len());
                let kind_j = if j % 3 == 0 { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
                let rec = OriginRecord::new(CHAIN, commitment(j as u64), 2, 1, [9; 32], j as u64 + 1, kind_j);
                rec.check_inclusion(&snapshot, j as u64, &siblings).unwrap();
            }
        }
        // Empty tree root (no leaves): nothing to prove.
        assert!(origin_path(&CHAIN, &[], 0).is_none());
    }
}

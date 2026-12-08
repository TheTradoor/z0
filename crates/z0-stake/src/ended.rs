//! The ended set of stake statement v3: the end tags (exit tags `H(chain, k)`) of every bond
//! whose unbond request took effect, as a fixed-depth Merkle tree of SORTED ADJACENT PAIRS, and
//! the non-membership witness an attestation (or a session-key registration) of an open-ended
//! bond carries.
//!
//! Tree: the sorted tags `t1 < ... < tn`, framed by the sentinels [`ENDED_LOW`] (64 zero bytes)
//! and [`ENDED_HIGH`] (64 `0xff` bytes), give the `n + 1` pairs `(LOW, t1), (t1, t2), ...,
//! (tn, HIGH)`. Pair `i` is leaf `i` of a depth-[`ENDED_DEPTH`] tree whose leaf value is the
//! pair commitment `H("z0.stake.ended-pair.v1", chain, low, high)`, hashed exactly like a note
//! commitment of the note tree (`z0_relation::merkle_leaf`, `merkle_parent`), so the stake
//! circuits reuse their Merkle path program. Unused leaves hold [`ENDED_EMPTY_LEAF`] (64 zero
//! bytes, not a hash output: no pair opens it).
//!
//! Non-membership of a tag `t`: a pair `(low, high)` at some leaf of the tree with
//! `low < t < high` (big-endian byte order). Because the ledger builds the tree from the sorted
//! set itself, no pair spans a member, so an ended bond has no witness. Inserting is a rebuild
//! (the ledger keeps the root per epoch); every node computes the same root.

use std::collections::BTreeSet;

use z0_relation::{merkle_leaf, merkle_parent, ChainId, Digest64, MerklePath};

use crate::{hash_fields, StakeError};

/// Depth of the ended-set tree (the note tree's depth: one Merkle path program).
pub const ENDED_DEPTH: usize = 32;
/// Lower sentinel of the sorted pairs.
pub const ENDED_LOW: Digest64 = [0; 64];
/// Upper sentinel of the sorted pairs.
pub const ENDED_HIGH: Digest64 = [0xff; 64];
/// Leaf node of an unused slot.
pub const ENDED_EMPTY_LEAF: Digest64 = [0; 64];

const ENDED_PAIR_DOMAIN: &[u8] = b"z0.stake.ended-pair.v1";

/// The value at a leaf of the ended-set tree: the commitment of one adjacent pair.
pub fn ended_pair_commitment(chain: &ChainId, low: &Digest64, high: &Digest64) -> Digest64 {
    hash_fields(ENDED_PAIR_DOMAIN, &[chain, low, high])
}

/// Witness that a tag is NOT in the ended set under a root: one adjacent pair around it and the
/// pair's path. Public data only (the pairs are public tags); it reveals the tag's neighbours to
/// whoever sees it, so it stays inside the private prover input.
pub struct EndedWitness {
    pub low: Digest64,
    pub high: Digest64,
    pub path: MerklePath,
}

impl EndedWitness {
    /// A copy (the path type has no `Clone`).
    pub fn duplicate(&self) -> Self {
        let view = self.path.private_prover_view();
        Self { low: self.low, high: self.high, path: MerklePath::new(view.index(), view.siblings().to_vec()).expect("a valid path") }
    }

    /// `low < tag < high` and the pair is a leaf of `root` on `chain` (depth [`ENDED_DEPTH`]).
    pub fn check(&self, chain: &ChainId, tag: &Digest64, root: &Digest64) -> Result<(), StakeError> {
        if !(self.low < *tag && *tag < self.high) {
            return Err(StakeError::BondEnded);
        }
        if self.path.private_prover_view().siblings().len() != ENDED_DEPTH {
            return Err(StakeError::EndedSetWitness);
        }
        if self.path.root(chain, &ended_pair_commitment(chain, &self.low, &self.high)) != *root {
            return Err(StakeError::EndedSetWitness);
        }
        Ok(())
    }
}

/// An ended set (the tags only; epochs and amounts are the ledger's records).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndedSet {
    tags: BTreeSet<Digest64>,
}

impl EndedSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_tags<'a>(tags: impl IntoIterator<Item = &'a Digest64>) -> Self {
        Self { tags: tags.into_iter().copied().collect() }
    }

    pub fn insert(&mut self, tag: Digest64) -> bool {
        self.tags.insert(tag)
    }

    pub fn contains(&self, tag: &Digest64) -> bool {
        self.tags.contains(tag)
    }

    pub fn len(&self) -> usize {
        self.tags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    /// The pair commitments in leaf order (`len() + 1` of them).
    fn pairs(&self, chain: &ChainId) -> Vec<Digest64> {
        let mut bounds: Vec<&Digest64> = Vec::with_capacity(self.tags.len() + 2);
        bounds.push(&ENDED_LOW);
        bounds.extend(self.tags.iter());
        bounds.push(&ENDED_HIGH);
        bounds.windows(2).map(|w| ended_pair_commitment(chain, w[0], w[1])).collect()
    }

    /// The tree levels bottom-up, each padded with that level's empty node, until one node is
    /// left (levels above the occupied part are all-empty prefixes and are completed by
    /// [`empty_nodes`]).
    fn levels(&self, chain: &ChainId) -> Vec<Vec<Digest64>> {
        let empty = empty_nodes(chain);
        let mut level: Vec<Digest64> = self.pairs(chain).iter().map(|c| merkle_leaf(chain, c)).collect();
        let mut out = Vec::with_capacity(ENDED_DEPTH + 1);
        for depth in 0..ENDED_DEPTH {
            if level.len() % 2 == 1 {
                level.push(empty[depth]);
            }
            out.push(level.clone());
            level = level.chunks(2).map(|p| merkle_parent(chain, &p[0], &p[1])).collect();
        }
        out.push(level);
        out
    }

    /// The root on `chain` (what the ledger publishes per epoch).
    pub fn root(&self, chain: &ChainId) -> Digest64 {
        self.levels(chain)[ENDED_DEPTH][0]
    }

    /// The non-membership witness of `tag`, `None` if `tag` is a member (or a sentinel).
    pub fn witness(&self, chain: &ChainId, tag: &Digest64) -> Option<EndedWitness> {
        if self.tags.contains(tag) || *tag <= ENDED_LOW || *tag >= ENDED_HIGH {
            return None;
        }
        // pair i = (bound i, bound i + 1); the first bound above `tag` closes it
        let i = self.tags.range(..*tag).count();
        let low = if i == 0 { ENDED_LOW } else { *self.tags.iter().nth(i - 1)? };
        let high = self.tags.range(*tag..).next().copied().unwrap_or(ENDED_HIGH);
        let levels = self.levels(chain);
        let mut siblings = Vec::with_capacity(ENDED_DEPTH);
        let mut at = i;
        for level in levels.iter().take(ENDED_DEPTH) {
            siblings.push(level[at ^ 1]);
            at >>= 1;
        }
        let path = MerklePath::new(i as u64, siblings).ok()?;
        Some(EndedWitness { low, high, path })
    }
}

/// `empty[d]`: the node of an all-empty subtree of height `d` (`empty[0]` is [`ENDED_EMPTY_LEAF`]).
fn empty_nodes(chain: &ChainId) -> Vec<Digest64> {
    let mut out = Vec::with_capacity(ENDED_DEPTH + 1);
    out.push(ENDED_EMPTY_LEAF);
    for d in 0..ENDED_DEPTH {
        out.push(merkle_parent(chain, &out[d], &out[d]));
    }
    out
}

/// The root of the empty ended set on `chain`.
pub fn empty_ended_root(chain: &ChainId) -> Digest64 {
    EndedSet::new().root(chain)
}

/// `tag + 1` or `tag - 1` as a 64-byte big-endian number, `None` on overflow.
fn step(tag: &Digest64, up: bool) -> Option<Digest64> {
    let mut out = *tag;
    for b in out.iter_mut().rev() {
        let (v, carry) = if up { b.overflowing_add(1) } else { b.overflowing_sub(1) };
        *b = v;
        if !carry {
            return Some(out);
        }
    }
    None
}

/// The pair `(tag - 1, tag + 1)`: the only open interval that holds `tag` and nothing else.
fn pin_pair(tag: &Digest64) -> Option<(Digest64, Digest64)> {
    Some((step(tag, false)?, step(tag, true)?))
}

/// Root of the tree whose only leaf is the pair `(tag - 1, tag + 1)`. An attestation that names
/// it as its ended root proves that its bond's end tag IS `tag`: no other value lies strictly
/// between the bounds, and every other leaf is empty. A finality registration names its bond
/// this way, so a proven offence of its session key reaches the bond. `None` only for the two
/// extreme values, which no hash output takes in practice.
pub fn pinned_ended_root(chain: &ChainId, tag: &Digest64) -> Option<Digest64> {
    let (low, high) = pin_pair(tag)?;
    let empty = empty_nodes(chain);
    let mut node = merkle_leaf(chain, &ended_pair_commitment(chain, &low, &high));
    for e in empty.iter().take(ENDED_DEPTH) {
        node = merkle_parent(chain, &node, e);
    }
    Some(node)
}

/// The witness of `tag` under [`pinned_ended_root`].
pub fn pinned_ended_witness(chain: &ChainId, tag: &Digest64) -> Option<EndedWitness> {
    let (low, high) = pin_pair(tag)?;
    let siblings = empty_nodes(chain).into_iter().take(ENDED_DEPTH).collect();
    Some(EndedWitness { low, high, path: MerklePath::new(0, siblings).ok()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainId = [7; 32];

    fn tag(b: u8) -> Digest64 {
        let mut t = [b; 64];
        t[63] = 1;
        t
    }

    #[test]
    fn members_have_no_witness_and_others_do() {
        let mut set = EndedSet::new();
        let root0 = set.root(&CHAIN);
        let w = set.witness(&CHAIN, &tag(5)).unwrap();
        assert_eq!((w.low, w.high), (ENDED_LOW, ENDED_HIGH));
        w.check(&CHAIN, &tag(5), &root0).unwrap();
        for b in [9, 3, 200, 17] {
            set.insert(tag(b));
        }
        let root = set.root(&CHAIN);
        assert_ne!(root, root0);
        for b in [9, 3, 200, 17] {
            assert!(set.witness(&CHAIN, &tag(b)).is_none(), "member {b}");
        }
        for b in [1, 4, 10, 18, 199, 250] {
            let w = set.witness(&CHAIN, &tag(b)).unwrap();
            w.check(&CHAIN, &tag(b), &root).unwrap();
            assert_eq!(w.check(&CHAIN, &tag(b), &root0), Err(StakeError::EndedSetWitness), "old root");
        }
        // A witness for a neighbour does not cover a member between its bounds.
        let w = set.witness(&CHAIN, &tag(10)).unwrap();
        assert_eq!(w.check(&CHAIN, &tag(9), &root), Err(StakeError::BondEnded));
        assert_eq!(w.check(&CHAIN, &tag(17), &root), Err(StakeError::BondEnded));
        // Order of insertion does not matter.
        let other = EndedSet::from_tags([tag(17), tag(200), tag(3), tag(9)].iter());
        assert_eq!(other.root(&CHAIN), root);
    }

    #[test]
    fn a_pinned_root_admits_exactly_one_tag() {
        let t = tag(9);
        let root = pinned_ended_root(&CHAIN, &t).unwrap();
        let w = pinned_ended_witness(&CHAIN, &t).unwrap();
        w.check(&CHAIN, &t, &root).unwrap();
        let (mut below, mut above) = (t, t);
        below[63] -= 1;
        above[63] += 1;
        for other in [below, above, tag(8), tag(10)] {
            assert_eq!(w.check(&CHAIN, &other, &root), Err(StakeError::BondEnded));
            let theirs = pinned_ended_witness(&CHAIN, &other).unwrap();
            assert_eq!(theirs.check(&CHAIN, &other, &root), Err(StakeError::EndedSetWitness));
        }
        assert_ne!(root, pinned_ended_root(&[8; 32], &t).unwrap());
        assert_ne!(root, EndedSet::from_tags([below, above].iter()).root(&CHAIN));
        let mut carry = [0u8; 64];
        carry[62] = 1;
        let (low, high) = pin_pair(&carry).unwrap();
        assert_eq!((low[62], low[63], high[62], high[63]), (0, 0xff, 1, 1));
        assert!(pinned_ended_root(&CHAIN, &ENDED_LOW).is_none() && pinned_ended_root(&CHAIN, &ENDED_HIGH).is_none());
    }

    #[test]
    fn root_is_chain_bound_and_odd_sizes_work() {
        let mut set = EndedSet::new();
        for b in 1..=9u8 {
            set.insert(tag(b * 20));
            let root = set.root(&CHAIN);
            assert_ne!(root, set.root(&[8; 32]));
            for probe in [0u8, 1, 21, 255] {
                if let Some(w) = set.witness(&CHAIN, &tag(probe)) {
                    w.check(&CHAIN, &tag(probe), &root).unwrap();
                }
            }
        }
    }
}

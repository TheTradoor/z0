//! Sparse Merkle tree of spent nullifiers (local accumulator).

use core::fmt;
#[path = "nullifier_nodes.rs"]
mod nodes;
pub use nodes::{NullifierNodeFile, NullifierNodeReadError};

use crate::{hash_fields, ChainId, Digest64};

pub const NULLIFIER_DEPTH: usize = 512;
pub const MAX_NULLIFIER_BATCH: usize = 8;

const EMPTY_DOMAIN: &[u8] = b"z0.relation.nullifier-empty.v1";
const OCCUPIED_DOMAIN: &[u8] = b"z0.relation.nullifier-occupied.v1";
const NODE_DOMAIN: &[u8] = b"z0.relation.nullifier-node.v1";

/// A nonmembership path for one insertion, siblings ordered from leaf to root. The nullifier
/// selects a 512-bit address, most significant bit first.
pub struct NullifierInsertion<'a> {
    nullifier: Digest64,
    siblings: &'a [Digest64],
}

impl<'a> NullifierInsertion<'a> {
    pub const fn new(nullifier: Digest64, siblings: &'a [Digest64]) -> Self {
        Self {
            nullifier,
            siblings,
        }
    }
}

/// Read-only local metadata, not authenticated history or a restore capability.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NullifierSnapshot {
    chain_id: ChainId,
    count: u64,
    root: Digest64,
}

impl NullifierSnapshot {
    pub const fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    pub const fn count(&self) -> u64 {
        self.count
    }

    pub const fn root(&self) -> Digest64 {
        self.root
    }
}

/// Nullifier tree root built from the empty root by valid insertions. The paths come from a
/// separate store; this type keeps no nullifier database.
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub struct NullifierAccumulator {
    chain_id: ChainId,
    count: u64,
    root: Digest64,
}

impl NullifierAccumulator {
    pub fn new(chain_id: ChainId) -> Self {
        let mut root = empty_leaf(&chain_id);
        for height in 0..NULLIFIER_DEPTH {
            root = parent(&chain_id, height, &root, &root);
        }
        Self {
            chain_id,
            count: 0,
            root,
        }
    }

    pub const fn snapshot(&self) -> NullifierSnapshot {
        NullifierSnapshot {
            chain_id: self.chain_id,
            count: self.count,
            root: self.root,
        }
    }

    pub(crate) fn staging_copy(&self) -> Self {
        Self {
            chain_id: self.chain_id,
            count: self.count,
            root: self.root,
        }
    }

    /// Insert 1..=8 nullifiers, or change nothing. Each path must reach the current staged root,
    /// including earlier insertions of the batch. A full batch makes at most 8,201 hash_fields
    /// calls, borrows at most 256 KiB of siblings and does not allocate.
    pub fn insert_batch(
        &mut self,
        insertions: &[NullifierInsertion<'_>],
    ) -> Result<NullifierSnapshot, NullifierError> {
        if !(1..=MAX_NULLIFIER_BATCH).contains(&insertions.len()) {
            return Err(NullifierError::InvalidBatchSize);
        }
        let next_count = self
            .count
            .checked_add(insertions.len() as u64)
            .ok_or(NullifierError::CountOverflow)?;
        for (index, insertion) in insertions.iter().enumerate() {
            if insertion.siblings.len() != NULLIFIER_DEPTH {
                return Err(NullifierError::InvalidPath);
            }
            if insertions[..index]
                .iter()
                .any(|earlier| earlier.nullifier == insertion.nullifier)
            {
                return Err(NullifierError::DuplicateNullifier);
            }
        }

        let empty = empty_leaf(&self.chain_id);
        let mut staged_root = self.root;
        for insertion in insertions {
            let vacant = fold_path(&self.chain_id, insertion, empty);
            if vacant != staged_root {
                return Err(NullifierError::InvalidPath);
            }
            let occupied = occupied_leaf(&self.chain_id, &insertion.nullifier);
            staged_root = fold_path(&self.chain_id, insertion, occupied);
        }

        *self = Self {
            chain_id: self.chain_id,
            count: next_count,
            root: staged_root,
        };
        Ok(self.snapshot())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NullifierError {
    InvalidBatchSize,
    InvalidPath,
    DuplicateNullifier,
    CountOverflow,
}

impl fmt::Display for NullifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidBatchSize => "invalid bounded nullifier batch",
            Self::InvalidPath => "invalid nullifier state path",
            Self::DuplicateNullifier => "duplicate nullifier in batch",
            Self::CountOverflow => "nullifier count overflow",
        })
    }
}

impl std::error::Error for NullifierError {}

fn empty_leaf(chain_id: &ChainId) -> Digest64 {
    hash_fields(EMPTY_DOMAIN, &[chain_id])
}

fn occupied_leaf(chain_id: &ChainId, nullifier: &Digest64) -> Digest64 {
    hash_fields(OCCUPIED_DOMAIN, &[chain_id, nullifier])
}

fn parent(
    chain_id: &ChainId,
    height: usize,
    left: &Digest64,
    right: &Digest64,
) -> Digest64 {
    let height = (height as u16).to_be_bytes();
    hash_fields(NODE_DOMAIN, &[chain_id, &height, left, right])
}

fn fold_path(
    chain_id: &ChainId,
    insertion: &NullifierInsertion<'_>,
    mut root: Digest64,
) -> Digest64 {
    for (height, sibling) in insertion.siblings.iter().enumerate() {
        root = if path_is_right(&insertion.nullifier, height) {
            parent(chain_id, height, sibling, &root)
        } else {
            parent(chain_id, height, &root, sibling)
        };
    }
    root
}

fn path_is_right(nullifier: &Digest64, height: usize) -> bool {
    // Height zero is the leaf's last address bit, not a truncated integer index.
    let root_bit = NULLIFIER_DEPTH - 1 - height;
    nullifier[root_bit / 8] & (1 << (7 - root_bit % 8)) != 0
}

#[cfg(all(test, not(z0_root_pair_tests)))]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const CHAIN: ChainId = [37; 32];

    fn key(last_byte: u8) -> Digest64 {
        let mut value = [0; 64];
        value[63] = last_byte;
        value
    }

    // Independent sparse-tree reference: byte prefixes identify nodes.
    fn reference(
        chain: &ChainId,
        keys: &[Digest64],
        query: Option<Digest64>,
    ) -> (Digest64, Vec<Digest64>) {
        assert!(keys.len() <= MAX_NULLIFIER_BATCH);
        let mut empty = [[0; 64]; 513];
        empty[0] = hash_fields(b"z0.relation.nullifier-empty.v1", &[chain]);
        for height in 0..512 {
            empty[height + 1] = hash_fields(
                b"z0.relation.nullifier-node.v1",
                &[chain, &(height as u16).to_be_bytes(), &empty[height], &empty[height]],
            );
        }
        let mut nodes = BTreeMap::new();
        for item in keys {
            let value = hash_fields(
                b"z0.relation.nullifier-occupied.v1",
                &[chain, item],
            );
            assert!(nodes.insert(*item, value).is_none());
        }
        let mut query_prefix = query.unwrap_or([0; 64]);
        let mut path = Vec::with_capacity(if query.is_some() { 512 } else { 0 });
        for height in 0..512 {
            let bit = 511 - height;
            let byte = bit / 8;
            let mask = 1u8 << (7 - bit % 8);
            if query.is_some() {
                let mut sibling = query_prefix;
                sibling[byte] ^= mask;
                path.push(*nodes.get(&sibling).unwrap_or(&empty[height]));
                query_prefix[byte] &= !mask;
            }
            let mut next = BTreeMap::new();
            for prefix in nodes.keys() {
                let mut left = *prefix;
                left[byte] &= !mask;
                if next.contains_key(&left) {
                    continue;
                }
                let mut right = left;
                right[byte] |= mask;
                let value = hash_fields(
                    b"z0.relation.nullifier-node.v1",
                    &[
                        chain,
                        &(height as u16).to_be_bytes(),
                        nodes.get(&left).unwrap_or(&empty[height]),
                        nodes.get(&right).unwrap_or(&empty[height]),
                    ],
                );
                next.insert(left, value);
            }
            nodes = next;
        }
        (*nodes.get(&[0; 64]).unwrap_or(&empty[512]), path)
    }

    fn sequential_paths(chain: &ChainId, keys: &[Digest64]) -> Vec<Vec<Digest64>> {
        assert!(keys.len() <= MAX_NULLIFIER_BATCH);
        keys.iter()
            .enumerate()
            .map(|(index, item)| reference(chain, &keys[..index], Some(*item)).1)
            .collect()
    }

    fn entries<'a>(
        keys: &[Digest64],
        paths: &'a [Vec<Digest64>],
    ) -> Vec<NullifierInsertion<'a>> {
        assert_eq!(keys.len(), paths.len());
        keys.iter()
            .zip(paths)
            .map(|(item, path)| NullifierInsertion::new(*item, path))
            .collect()
    }

    fn unchanged(state: &NullifierAccumulator, before: NullifierSnapshot) {
        assert!(state.chain_id == before.chain_id);
        assert!(state.count == before.count);
        assert!(state.root == before.root);
    }

    fn expect_error(
        state: &mut NullifierAccumulator,
        batch: &[NullifierInsertion<'_>],
        expected: NullifierError,
    ) {
        let before = state.snapshot();
        assert!(matches!(state.insert_batch(batch), Err(error) if error == expected));
        unchanged(state, before);
    }

    #[test]
    fn empty_root_is_chain_bound_and_snapshot_is_owned() {
        let mut state = NullifierAccumulator::new(CHAIN);
        let before = state.snapshot();
        assert!(before.chain_id() == CHAIN);
        assert_eq!(before.count(), 0);
        assert!(before.root() == reference(&CHAIN, &[], None).0);
        assert!(before.root() != NullifierAccumulator::new([38; 32]).snapshot().root());
        let path = reference(&CHAIN, &[], Some(key(1))).1;
        state.insert_batch(&[NullifierInsertion::new(key(1), &path)]).unwrap();
        assert_eq!(before.count(), 0);
        assert!(before.root() != state.snapshot().root());
        assert_eq!(state.snapshot().count(), 1);
    }

    #[test]
    fn zero_nullifier_is_an_occupied_leaf() {
        let mut state = NullifierAccumulator::new(CHAIN);
        let empty_root = state.snapshot().root();
        let path = reference(&CHAIN, &[], Some([0; 64])).1;
        let after = state.insert_batch(&[NullifierInsertion::new([0; 64], &path)]).unwrap();
        assert_eq!(after.count(), 1);
        assert!(after.root() != empty_root);
        assert!(after.root() == reference(&CHAIN, &[[0; 64]], None).0);
    }

    #[test]
    fn full_width_keys_preserve_high_and_low_bits() {
        for selected in 0..512 {
            let mut value = [0; 64];
            value[selected / 8] = 1 << (7 - selected % 8);
            for height in 0..512 {
                assert_eq!(path_is_right(&value, height), height == 511 - selected);
            }
        }
        let mut high = [0; 64];
        high[0] = 128;
        let mut middle = [0; 64];
        middle[31] = 1;
        let keys = [[0; 64], high, middle, key(1)];
        let paths = sequential_paths(&CHAIN, &keys);
        let mut state = NullifierAccumulator::new(CHAIN);
        let after = state.insert_batch(&entries(&keys, &paths)).unwrap();
        assert_eq!(after.count(), 4);
        assert!(after.root() == reference(&CHAIN, &keys, None).0);
    }

    #[test]
    fn sequential_batch_paths_match_independent_tree() {
        let keys = [key(0), key(1), key(2), key(3), key(4), key(5), key(6), key(7)];
        let paths = sequential_paths(&CHAIN, &keys);
        let batch = entries(&keys, &paths);
        let mut together = NullifierAccumulator::new(CHAIN);
        let mut sequential = NullifierAccumulator::new(CHAIN);
        let result = together.insert_batch(&batch).unwrap();
        for insertion in &batch {
            sequential.insert_batch(std::slice::from_ref(insertion)).unwrap();
        }
        assert_eq!(result.count(), 8);
        assert!(result == sequential.snapshot());
        assert!(result.root() == reference(&CHAIN, &keys, None).0);
    }

    #[test]
    fn insertion_order_has_one_canonical_root() {
        let forward = [key(0), key(1), key(2)];
        let reverse = [key(2), key(1), key(0)];
        let mut first = NullifierAccumulator::new(CHAIN);
        let mut second = NullifierAccumulator::new(CHAIN);
        first.insert_batch(&entries(&forward, &sequential_paths(&CHAIN, &forward))).unwrap();
        second.insert_batch(&entries(&reverse, &sequential_paths(&CHAIN, &reverse))).unwrap();
        assert!(first.snapshot() == second.snapshot());
        assert!(first.snapshot().root() == reference(&CHAIN, &forward, None).0);
    }

    #[test]
    fn duplicate_and_currently_occupied_keys_are_rejected() {
        let mut state = NullifierAccumulator::new(CHAIN);
        let vacant = reference(&CHAIN, &[], Some(key(1))).1;
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &vacant), NullifierInsertion::new(key(1), &vacant)],
            NullifierError::DuplicateNullifier,
        );
        state.insert_batch(&[NullifierInsertion::new(key(1), &vacant)]).unwrap();
        let occupied = reference(&CHAIN, &[key(1)], Some(key(1))).1;
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &occupied)],
            NullifierError::InvalidPath,
        );
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &vacant)],
            NullifierError::InvalidPath,
        );
    }

    #[test]
    fn stale_and_nonsequential_paths_are_rejected() {
        let mut state = NullifierAccumulator::new(CHAIN);
        let first = reference(&CHAIN, &[], Some(key(1))).1;
        let stale = reference(&CHAIN, &[], Some(key(2))).1;
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &first), NullifierInsertion::new(key(2), &stale)],
            NullifierError::InvalidPath,
        );
        state.insert_batch(&[NullifierInsertion::new(key(1), &first)]).unwrap();
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(2), &stale)],
            NullifierError::InvalidPath,
        );
        let current = reference(&CHAIN, &[key(1)], Some(key(2))).1;
        state.insert_batch(&[NullifierInsertion::new(key(2), &current)]).unwrap();
        assert!(state.snapshot().root() == reference(&CHAIN, &[key(1), key(2)], None).0);
    }

    #[test]
    fn invalid_late_path_preserves_every_state_field() {
        let keys = [key(1), key(2), key(3)];
        let mut paths = sequential_paths(&CHAIN, &keys);
        paths[2][511][63] ^= 1;
        let mut state = NullifierAccumulator::new(CHAIN);
        expect_error(&mut state, &entries(&keys, &paths), NullifierError::InvalidPath);
        let corrected = reference(&CHAIN, &keys[..2], Some(keys[2])).1;
        paths[2] = corrected;
        state.insert_batch(&entries(&keys, &paths)).unwrap();
        assert!(state.snapshot().root() == reference(&CHAIN, &keys, None).0);
    }

    #[test]
    fn malformed_sizes_and_context_paths_preserve_state() {
        let mut state = NullifierAccumulator::new(CHAIN);
        expect_error(&mut state, &[], NullifierError::InvalidBatchSize);
        let path = reference(&CHAIN, &[], Some(key(1))).1;
        let too_many: Vec<_> = (0..9)
            .map(|_| NullifierInsertion::new(key(1), &path))
            .collect();
        expect_error(&mut state, &too_many, NullifierError::InvalidBatchSize);
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &path[..511])],
            NullifierError::InvalidPath,
        );
        let mut long = path.clone();
        long.push([0; 64]);
        expect_error(&mut state, &[NullifierInsertion::new(key(1), &long)], NullifierError::InvalidPath);
        let wrong_chain = reference(&[38; 32], &[], Some(key(1))).1;
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &wrong_chain)],
            NullifierError::InvalidPath,
        );
        state.insert_batch(&[NullifierInsertion::new(key(1), &path)]).unwrap();
        let bound_to_another_key = reference(&CHAIN, &[key(1)], Some(key(2))).1;
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(0), &bound_to_another_key)],
            NullifierError::InvalidPath,
        );
        let mut swapped = reference(&CHAIN, &[key(1)], Some(key(2))).1;
        swapped.swap(0, 511);
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(2), &swapped)],
            NullifierError::InvalidPath,
        );
    }

    #[test]
    fn counter_overflow_precedes_path_hashing() {
        let mut state = NullifierAccumulator::new(CHAIN);
        // Counter fault injection only; this is not a valid restored history.
        state.count = u64::MAX;
        let unusable = [[0; 64]; 512];
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &unusable)],
            NullifierError::CountOverflow,
        );
        state.count = u64::MAX - 1;
        expect_error(
            &mut state,
            &[NullifierInsertion::new(key(1), &unusable), NullifierInsertion::new(key(2), &unusable)],
            NullifierError::CountOverflow,
        );
    }
}

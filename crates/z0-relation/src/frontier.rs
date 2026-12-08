//! Append-only local commitment storage with fixed depth and bounded batches.
//!
//! Empty positions hold the leaf hash of a zero commitment, so appending zero commitments can
//! leave the root unchanged; keep the leaf count with the root.

use std::fmt;

use crate::{merkle_leaf, merkle_parent, ChainId, Digest64, MAX_MERKLE_DEPTH};

pub const FRONTIER_DEPTH: usize = MAX_MERKLE_DEPTH;
pub const FRONTIER_CAPACITY: u64 = 1u64 << FRONTIER_DEPTH;
pub const MAX_FRONTIER_BATCH: usize = 8;

/// Read-only metadata from one local frontier. It cannot restore a frontier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrontierSnapshot {
    chain_id: ChainId,
    leaf_count: u64,
    root: Digest64,
}

impl FrontierSnapshot {
    pub const fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub const fn root(&self) -> Digest64 {
        self.root
    }
}

/// Description of a completed storage append, without payment authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrontierAppend {
    first_index: u64,
    appended: u8,
    before: FrontierSnapshot,
    after: FrontierSnapshot,
}

impl FrontierAppend {
    pub const fn first_index(&self) -> u64 {
        self.first_index
    }

    pub const fn appended(&self) -> u8 {
        self.appended
    }

    pub const fn before(&self) -> FrontierSnapshot {
        self.before
    }

    pub const fn after(&self) -> FrontierSnapshot {
        self.after
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrontierError {
    InvalidBatchSize,
    CapacityExceeded,
}

impl fmt::Display for FrontierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidBatchSize => "commitment batch must contain one through eight items",
            Self::CapacityExceeded => "commitment frontier capacity exceeded",
        })
    }
}

impl std::error::Error for FrontierError {}

/// Linear commitment accumulator. A set bit of `leaf_count` marks a complete subtree in
/// `nodes`; unused nodes are zero. At capacity all 32 carries have merged into `root`.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub struct CommitmentFrontier {
    chain_id: ChainId,
    leaf_count: u64,
    nodes: [Digest64; FRONTIER_DEPTH],
    empty: [Digest64; FRONTIER_DEPTH + 1],
    root: Digest64,
}

impl CommitmentFrontier {
    pub fn new(chain_id: ChainId) -> Self {
        let mut empty = [[0; 64]; FRONTIER_DEPTH + 1];
        empty[0] = merkle_leaf(&chain_id, &[0; 64]);
        for height in 0..FRONTIER_DEPTH {
            empty[height + 1] = merkle_parent(&chain_id, &empty[height], &empty[height]);
        }
        let root = empty[FRONTIER_DEPTH];
        Self {
            chain_id,
            leaf_count: 0,
            nodes: [[0; 64]; FRONTIER_DEPTH],
            empty,
            root,
        }
    }

    pub const fn snapshot(&self) -> FrontierSnapshot {
        FrontierSnapshot {
            chain_id: self.chain_id,
            leaf_count: self.leaf_count,
            root: self.root,
        }
    }

    /// Leaf count, subtree nodes and root, for [`Self::from_parts`].
    pub fn parts(&self) -> (u64, [Digest64; FRONTIER_DEPTH], Digest64) {
        (self.leaf_count, self.nodes, self.root)
    }

    /// The frontier with these parts; `None` unless the nodes give the root.
    pub fn from_parts(chain_id: ChainId, leaf_count: u64, nodes: [Digest64; FRONTIER_DEPTH], root: Digest64) -> Option<Self> {
        if leaf_count > FRONTIER_CAPACITY {
            return None;
        }
        let mut f = Self::new(chain_id);
        f.leaf_count = leaf_count;
        f.nodes = nodes;
        f.root = root;
        (leaf_count == FRONTIER_CAPACITY || f.padded_root() == root).then_some(f)
    }

    pub(crate) fn staging_copy(&self) -> Self {
        Self {
            chain_id: self.chain_id,
            leaf_count: self.leaf_count,
            nodes: self.nodes,
            empty: self.empty,
            root: self.root,
        }
    }

    /// Append one to eight commitments. Size and capacity errors leave every field unchanged.
    pub fn append_batch(
        &mut self,
        commitments: &[Digest64],
    ) -> Result<FrontierAppend, FrontierError> {
        if !(1..=MAX_FRONTIER_BATCH).contains(&commitments.len()) {
            return Err(FrontierError::InvalidBatchSize);
        }
        let next_count = self
            .leaf_count
            .checked_add(commitments.len() as u64)
            .filter(|count| *count <= FRONTIER_CAPACITY)
            .ok_or(FrontierError::CapacityExceeded)?;
        let before = self.snapshot();
        let mut staged = self.staging_copy();
        for commitment in commitments {
            staged.append_one(commitment);
        }
        if next_count < FRONTIER_CAPACITY {
            staged.root = staged.padded_root();
        }
        let appended = FrontierAppend {
            first_index: before.leaf_count,
            appended: commitments.len() as u8,
            before,
            after: staged.snapshot(),
        };
        *self = staged;
        Ok(appended)
    }

    fn append_one(&mut self, commitment: &Digest64) {
        let index = self.leaf_count;
        let mut node = merkle_leaf(&self.chain_id, commitment);
        let mut placed = false;
        for height in 0..FRONTIER_DEPTH {
            if (index >> height) & 1 == 0 {
                self.nodes[height] = node;
                placed = true;
                break;
            }
            node = merkle_parent(&self.chain_id, &self.nodes[height], &node);
            self.nodes[height] = [0; 64];
        }
        if !placed {
            // The preflight permits this only for the final leaf at capacity.
            self.root = node;
        }
        self.leaf_count = index + 1;
    }

    fn padded_root(&self) -> Digest64 {
        let mut root = self.empty[0];
        for height in 0..FRONTIER_DEPTH {
            root = if (self.leaf_count >> height) & 1 == 1 {
                merkle_parent(&self.chain_id, &self.nodes[height], &root)
            } else {
                merkle_parent(&self.chain_id, &root, &self.empty[height])
            };
        }
        root
    }
}

#[cfg(all(test, not(z0_root_pair_tests)))]
mod tests {
    use super::*;
    use crate::MerklePath;

    type PrivateState = (
        ChainId,
        u64,
        [Digest64; FRONTIER_DEPTH],
        [Digest64; FRONTIER_DEPTH + 1],
        Digest64,
    );

    fn private_state(frontier: &CommitmentFrontier) -> PrivateState {
        (
            frontier.chain_id,
            frontier.leaf_count,
            frontier.nodes,
            frontier.empty,
            frontier.root,
        )
    }

    // Each occupied subtree is exactly 2^height zero-commitment leaves, so this builds the
    // zero-prefix state without running that many appends.
    fn zero_prefix(chain: ChainId, count: u64) -> CommitmentFrontier {
        assert!(count <= FRONTIER_CAPACITY);
        let mut frontier = CommitmentFrontier::new(chain);
        for height in 0..FRONTIER_DEPTH {
            if (count >> height) & 1 == 1 {
                frontier.nodes[height] = frontier.empty[height];
            }
        }
        frontier.leaf_count = count;
        frontier
    }

    #[test]
    fn invalid_batches_preserve_every_private_field() {
        let mut frontier = CommitmentFrontier::new([7; 32]);
        frontier.append_batch(&[[1; 64], [2; 64]]).unwrap();
        let before = private_state(&frontier);
        assert_eq!(
            frontier.append_batch(&[]),
            Err(FrontierError::InvalidBatchSize)
        );
        assert_eq!(private_state(&frontier), before);
        assert_eq!(
            frontier.append_batch(&[[9; 64]; MAX_FRONTIER_BATCH + 1]),
            Err(FrontierError::InvalidBatchSize)
        );
        assert_eq!(private_state(&frontier), before);

        let mut near = zero_prefix([8; 32], FRONTIER_CAPACITY - 1);
        let before = private_state(&near);
        assert_eq!(
            near.append_batch(&[[3; 64], [4; 64]]),
            Err(FrontierError::CapacityExceeded)
        );
        assert_eq!(private_state(&near), before);

        let mut full = zero_prefix([9; 32], FRONTIER_CAPACITY);
        let before = private_state(&full);
        assert_eq!(
            full.append_batch(&[[5; 64]]),
            Err(FrontierError::CapacityExceeded)
        );
        assert_eq!(private_state(&full), before);
    }

    #[test]
    fn nonzero_final_leaf_preserves_height_32_carry() {
        let chain = [10; 32];
        let commitment = [0x71; 64];
        let mut frontier = zero_prefix(chain, FRONTIER_CAPACITY - 1);
        let expected = MerklePath::new(
            FRONTIER_CAPACITY - 1,
            frontier.empty[..FRONTIER_DEPTH].to_vec(),
        )
        .unwrap()
        .root(&chain, &commitment);
        let empty_root = frontier.empty[FRONTIER_DEPTH];
        let receipt = frontier.append_batch(&[commitment]).unwrap();
        assert_eq!(receipt.first_index(), FRONTIER_CAPACITY - 1);
        assert_eq!(receipt.appended(), 1);
        assert_eq!(receipt.before().leaf_count(), FRONTIER_CAPACITY - 1);
        assert_eq!(receipt.after().leaf_count(), FRONTIER_CAPACITY);
        assert_eq!(frontier.snapshot().root(), expected);
        assert_ne!(expected, empty_root);
        assert_eq!(frontier.nodes, [[0; 64]; FRONTIER_DEPTH]);
        let before = private_state(&frontier);
        assert_eq!(
            frontier.append_batch(&[commitment]),
            Err(FrontierError::CapacityExceeded)
        );
        assert_eq!(private_state(&frontier), before);
    }

    #[test]
    fn nonzero_final_pair_preserves_height_32_carry() {
        let chain = [11; 32];
        let first = [0x72; 64];
        let second = [0x73; 64];
        let mut frontier = zero_prefix(chain, FRONTIER_CAPACITY - 2);
        let mut siblings = Vec::with_capacity(FRONTIER_DEPTH);
        siblings.push(merkle_leaf(&chain, &first));
        siblings.extend_from_slice(&frontier.empty[1..FRONTIER_DEPTH]);
        let expected = MerklePath::new(FRONTIER_CAPACITY - 1, siblings)
            .unwrap()
            .root(&chain, &second);
        let empty_root = frontier.empty[FRONTIER_DEPTH];
        let receipt = frontier.append_batch(&[first, second]).unwrap();
        assert_eq!(receipt.first_index(), FRONTIER_CAPACITY - 2);
        assert_eq!(receipt.appended(), 2);
        assert_eq!(receipt.before().leaf_count(), FRONTIER_CAPACITY - 2);
        assert_eq!(receipt.after().leaf_count(), FRONTIER_CAPACITY);
        assert_eq!(frontier.snapshot().root(), expected);
        assert_ne!(expected, empty_root);
        assert_eq!(frontier.nodes, [[0; 64]; FRONTIER_DEPTH]);
        let before = private_state(&frontier);
        assert_eq!(
            frontier.append_batch(&[first]),
            Err(FrontierError::CapacityExceeded)
        );
        assert_eq!(private_state(&frontier), before);
    }
}

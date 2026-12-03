use crate::{
    hash_fields, ChainId, Digest64, FrontierSnapshot, RelationError, FRONTIER_CAPACITY, FRONTIER_DEPTH,
};

pub const MAX_MERKLE_DEPTH: usize = 32;

/// Local membership witness with an exact index range for its depth.
pub struct MerklePath {
    index: u64,
    siblings: Vec<Digest64>,
}

/// Borrowed view of one membership witness for the local prover. No public constructor,
/// Debug, Clone or serialization.
pub struct PrivateMerklePathView<'a> {
    path: &'a MerklePath,
}

impl<'a> PrivateMerklePathView<'a> {
    /// Original private index. This value is not a public statement field.
    pub const fn index(&self) -> u64 { self.path.index }

    /// Original ordered active siblings, borrowed from the same immutable path.
    pub fn siblings(&self) -> &'a [Digest64] { &self.path.siblings }
}

impl MerklePath {
    /// Borrow the original path for local witness assignment.
    pub fn private_prover_view(&self) -> PrivateMerklePathView<'_> {
        PrivateMerklePathView { path: self }
    }

    pub fn new(index: u64, siblings: Vec<Digest64>) -> Result<Self, RelationError> {
        if siblings.len() > MAX_MERKLE_DEPTH || index >> siblings.len() != 0 {
            return Err(RelationError::InvalidPath);
        }
        Ok(Self { index, siblings })
    }

    /// Check that an occupied leaf is in a local snapshot at the fixed storage depth. Keep the
    /// path and the result private.
    pub fn check_frontier_membership(
        &self,
        snapshot: &FrontierSnapshot,
        commitment: &Digest64,
    ) -> Result<(), RelationError> {
        if self.siblings.len() != FRONTIER_DEPTH
            || snapshot.leaf_count() > FRONTIER_CAPACITY
            || self.index >= snapshot.leaf_count()
        {
            return Err(RelationError::InvalidPath);
        }
        if self.root(&snapshot.chain_id(), commitment) != snapshot.root() {
            return Err(RelationError::InvalidPath);
        }
        Ok(())
    }

    pub fn root(&self, chain: &ChainId, commitment: &Digest64) -> Digest64 {
        let mut root = merkle_leaf(chain, commitment);
        for (level, sibling) in self.siblings.iter().enumerate() {
            root = if (self.index >> level) & 1 == 0 {
                merkle_parent(chain, &root, sibling)
            } else {
                merkle_parent(chain, sibling, &root)
            };
        }
        root
    }
}

pub fn merkle_leaf(chain: &ChainId, commitment: &Digest64) -> Digest64 {
    hash_fields(b"z0.relation.merkle-leaf.v1", &[chain, commitment])
}

pub fn merkle_parent(chain: &ChainId, left: &Digest64, right: &Digest64) -> Digest64 {
    hash_fields(b"z0.relation.merkle-node.v1", &[chain, left, right])
}

impl MerklePath {
    /// Bytes allocated for the retained siblings, including spare capacity.
    pub fn retained_allocation_bytes(&self) -> Result<usize, RelationError> {
        self.siblings.capacity().checked_mul(core::mem::size_of::<Digest64>())
            .ok_or(RelationError::LimitExceeded)
    }
}

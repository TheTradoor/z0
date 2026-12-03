//! Atomic local storage for public commitments and nullifiers.

use core::fmt;

use crate::{
    ChainId, CommitmentFrontier, Digest64, FrontierError, NullifierAccumulator,
    NullifierError, NullifierInsertion, MAX_FRONTIER_BATCH, MAX_NULLIFIER_BATCH,
};

/// Counts and roots captured together from one local storage owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicStorageSnapshot {
    chain_id: ChainId,
    commitment_count: u64,
    commitment_root: Digest64,
    nullifier_count: u64,
    nullifier_root: Digest64,
}

impl PublicStorageSnapshot {
    pub const fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    pub const fn commitment_count(&self) -> u64 {
        self.commitment_count
    }

    pub const fn commitment_root(&self) -> Digest64 {
        self.commitment_root
    }

    pub const fn nullifier_count(&self) -> u64 {
        self.nullifier_count
    }

    pub const fn nullifier_root(&self) -> Digest64 {
        self.nullifier_root
    }
}

/// Metadata for a completed storage batch, without payment authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicStorageReceipt {
    first_commitment_index: u64,
    appended_commitments: u8,
    inserted_nullifiers: u8,
    before: PublicStorageSnapshot,
    after: PublicStorageSnapshot,
}

impl PublicStorageReceipt {
    pub const fn first_commitment_index(&self) -> u64 {
        self.first_commitment_index
    }

    pub const fn appended_commitments(&self) -> u8 {
        self.appended_commitments
    }

    pub const fn inserted_nullifiers(&self) -> u8 {
        self.inserted_nullifiers
    }

    pub const fn before(&self) -> PublicStorageSnapshot {
        self.before
    }

    pub const fn after(&self) -> PublicStorageSnapshot {
        self.after
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicStorageError {
    Commitment(FrontierError),
    Nullifier(NullifierError),
}

impl fmt::Display for PublicStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Commitment(error) => fmt::Display::fmt(error, f),
            Self::Nullifier(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for PublicStorageError {}

/// One chain's commitment and nullifier accumulators. Nullifier paths are untrusted input and
/// must reach each successive staged root.
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub struct LocalPublicStorage {
    frontier: CommitmentFrontier,
    nullifiers: NullifierAccumulator,
}

impl LocalPublicStorage {
    pub fn new(chain_id: ChainId) -> Self {
        Self {
            frontier: CommitmentFrontier::new(chain_id),
            nullifiers: NullifierAccumulator::new(chain_id),
        }
    }

    pub const fn snapshot(&self) -> PublicStorageSnapshot {
        let frontier = self.frontier.snapshot();
        let nullifiers = self.nullifiers.snapshot();
        PublicStorageSnapshot {
            chain_id: frontier.chain_id(),
            commitment_count: frontier.leaf_count(),
            commitment_root: frontier.root(),
            nullifier_count: nullifiers.count(),
            nullifier_root: nullifiers.root(),
        }
    }

    pub(crate) fn staging_copy(&self) -> Self {
        Self {
            frontier: self.frontier.staging_copy(),
            nullifiers: self.nullifiers.staging_copy(),
        }
    }

    /// Store 1..=8 commitments and 1..=8 sequential nullifier paths atomically. Every error leaves
    /// both stores unchanged.
    pub fn store_batch(
        &mut self,
        commitments: &[Digest64],
        insertions: &[NullifierInsertion<'_>],
    ) -> Result<PublicStorageReceipt, PublicStorageError> {
        if !(1..=MAX_FRONTIER_BATCH).contains(&commitments.len()) {
            return Err(PublicStorageError::Commitment(
                FrontierError::InvalidBatchSize,
            ));
        }
        if !(1..=MAX_NULLIFIER_BATCH).contains(&insertions.len()) {
            return Err(PublicStorageError::Nullifier(
                NullifierError::InvalidBatchSize,
            ));
        }
        let before = self.snapshot();
        let mut staged = self.staging_copy();
        let appended = staged
            .frontier
            .append_batch(commitments)
            .map_err(PublicStorageError::Commitment)?;
        staged
            .nullifiers
            .insert_batch(insertions)
            .map_err(PublicStorageError::Nullifier)?;
        let receipt = PublicStorageReceipt {
            first_commitment_index: appended.first_index(),
            appended_commitments: appended.appended(),
            inserted_nullifiers: insertions.len() as u8,
            before,
            after: staged.snapshot(),
        };
        *self = staged;
        Ok(receipt)
    }
}

#[cfg(all(test, not(z0_root_pair_tests)))]
mod tests {
    use super::*;
    use crate::{hash_fields, NULLIFIER_DEPTH};

    const CHAIN: ChainId = [47; 32];

    fn key(last: u8) -> Digest64 {
        let mut value = [0; 64];
        value[63] = last;
        value
    }

    fn empty_path() -> [Digest64; NULLIFIER_DEPTH] {
        let mut path = [[0; 64]; NULLIFIER_DEPTH];
        let mut node = hash_fields(b"z0.relation.nullifier-empty.v1", &[&CHAIN]);
        for (height, sibling) in path.iter_mut().enumerate() {
            *sibling = node;
            node = hash_fields(
                b"z0.relation.nullifier-node.v1",
                &[&CHAIN, &(height as u16).to_be_bytes(), &node, &node],
            );
        }
        path
    }

    fn path_after_zero() -> [Digest64; NULLIFIER_DEPTH] {
        let mut path = empty_path();
        path[0] = hash_fields(
            b"z0.relation.nullifier-occupied.v1",
            &[&CHAIN, &key(0)],
        );
        path
    }

    #[test]
    fn late_nullifier_failure_preserves_every_owned_field() {
        let mut storage = LocalPublicStorage::new(CHAIN);
        let before = storage.staging_copy();
        let empty = empty_path();
        let mut first_only = NullifierAccumulator::new(CHAIN);
        first_only
            .insert_batch(&[NullifierInsertion::new(key(0), &empty)])
            .unwrap();
        assert_eq!(
            storage.store_batch(
                &[[91; 64], [92; 64]],
                &[
                    NullifierInsertion::new(key(0), &empty),
                    NullifierInsertion::new(key(1), &empty),
                ],
            ),
            Err(PublicStorageError::Nullifier(NullifierError::InvalidPath))
        );
        assert_eq!(storage, before);
        let second = path_after_zero();
        storage
            .store_batch(
                &[[91; 64], [92; 64]],
                &[
                    NullifierInsertion::new(key(0), &empty),
                    NullifierInsertion::new(key(1), &second),
                ],
            )
            .unwrap();
        assert_eq!(storage.snapshot().commitment_count(), 2);
        assert_eq!(storage.snapshot().nullifier_count(), 2);
    }

    #[test]
    fn invalid_sizes_preserve_every_owned_field() {
        let mut storage = LocalPublicStorage::new(CHAIN);
        let empty = empty_path();
        storage
            .store_batch(&[[93; 64]], &[NullifierInsertion::new(key(0), &empty)])
            .unwrap();
        let before = storage.staging_copy();
        let next = path_after_zero();
        let valid = [NullifierInsertion::new(key(1), &next)];
        let too_many: [_; MAX_NULLIFIER_BATCH + 1] =
            std::array::from_fn(|_| NullifierInsertion::new(key(1), &next));
        let commitment_error =
            PublicStorageError::Commitment(FrontierError::InvalidBatchSize);
        let nullifier_error =
            PublicStorageError::Nullifier(NullifierError::InvalidBatchSize);
        assert_eq!(storage.store_batch(&[], &valid), Err(commitment_error));
        assert_eq!(storage, before);
        assert_eq!(
            storage.store_batch(&[[94; 64]; MAX_FRONTIER_BATCH + 1], &valid),
            Err(commitment_error)
        );
        assert_eq!(storage, before);
        assert_eq!(storage.store_batch(&[[94; 64]], &[]), Err(nullifier_error));
        assert_eq!(storage, before);
        assert_eq!(
            storage.store_batch(&[[94; 64]], &too_many),
            Err(nullifier_error)
        );
        assert_eq!(storage, before);
    }

    #[test]
    fn duplicate_nullifiers_preserve_every_owned_field() {
        let mut storage = LocalPublicStorage::new(CHAIN);
        let empty = empty_path();
        storage
            .store_batch(&[[95; 64]], &[NullifierInsertion::new(key(0), &empty)])
            .unwrap();
        let before = storage.staging_copy();
        let next = path_after_zero();
        assert_eq!(
            storage.store_batch(
                &[[96; 64]],
                &[
                    NullifierInsertion::new(key(1), &next),
                    NullifierInsertion::new(key(1), &next),
                ],
            ),
            Err(PublicStorageError::Nullifier(
                NullifierError::DuplicateNullifier
            ))
        );
        assert_eq!(storage, before);
    }
}

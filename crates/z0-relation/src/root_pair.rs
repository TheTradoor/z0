//! Commitment and nullifier stores kept together, with one predecessor and one data revision.
//! Origin records remain claims.

use core::fmt;
use crate::{
    hash_fields, ChainId, Digest64, LocalPublicStorage, NullifierInsertion, OriginError,
    OriginFrontier, PublicStorageError, MAX_FRONTIER_BATCH, MAX_NULLIFIER_BATCH,
    ORIGIN_CAPACITY,
};
#[cfg(test)]
use crate::{OriginRecord, MAX_ORIGIN_BATCH};

pub const ROOT_PAIR_DATA_VERSION: u16 = 1;
const DOMAIN: &[u8] = b"z0.relation.root-pair-data.v1";

/// Read-only owned metadata. It is not a restore or spending capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootPairSnapshot {
    chain: ChainId,
    revision: u64,
    commitment_count: u64,
    commitment_root: Digest64,
    nullifier_count: u64,
    nullifier_root: Digest64,
    origin_count: u64,
    origin_root: Digest64,
}
impl RootPairSnapshot {
    pub const fn chain_id(&self) -> ChainId { self.chain }
    pub const fn revision(&self) -> u64 { self.revision }
    pub const fn commitment_count(&self) -> u64 { self.commitment_count }
    pub const fn commitment_root(&self) -> Digest64 { self.commitment_root }
    pub const fn nullifier_count(&self) -> u64 { self.nullifier_count }
    pub const fn nullifier_root(&self) -> Digest64 { self.nullifier_root }
    pub const fn origin_count(&self) -> u64 { self.origin_count }
    pub const fn origin_root(&self) -> Digest64 { self.origin_root }

    /// Dev binding of both stores, all counts and the local revision.
    pub fn binding(&self) -> Digest64 {
        hash_fields(DOMAIN, &[
            &ROOT_PAIR_DATA_VERSION.to_be_bytes(), &self.chain, &self.revision.to_be_bytes(),
            &self.commitment_count.to_be_bytes(), &self.commitment_root,
            &self.nullifier_count.to_be_bytes(), &self.nullifier_root,
            &self.origin_count.to_be_bytes(), &self.origin_root,
        ])
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootPairDataError {
    StalePredecessor, StateInvariant, InvalidBatch, RevisionOverflow,
    Origin(OriginError), Public(PublicStorageError),
}
impl fmt::Display for RootPairDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StalePredecessor => f.write_str("root pair predecessor differs"),
            Self::StateInvariant => f.write_str("root pair owned state invariant"),
            Self::InvalidBatch => f.write_str("root pair batch must contain one through eight items"),
            Self::RevisionOverflow => f.write_str("root pair local revision overflow"),
            Self::Origin(error) => write!(f, "origin data update: {error:?}"),
            Self::Public(error) => fmt::Display::fmt(error, f),
        }
    }
}
impl std::error::Error for RootPairDataError {}

#[derive(Debug)]
pub enum IndexedEffectError {
    State(RootPairDataError),
    Nodes(crate::NullifierNodeReadError),
}

/// Both stores, created empty for the same chain.
pub struct LocalRootPairData {
    chain: ChainId, revision: u64,
    public: LocalPublicStorage, origins: OriginFrontier,
}
/// Staged data for [`LocalRootPairData::publish_data`].
#[cfg(test)]
pub(crate) struct StagedRootPairData {
    before: RootPairSnapshot, next: LocalRootPairData,
    appended: u8, inserted: u8,
}
#[cfg(test)]
impl StagedRootPairData {
    pub(crate) const fn before(&self) -> RootPairSnapshot { self.before }
    pub(crate) fn after(&self) -> Result<RootPairSnapshot, RootPairDataError> { self.next.snapshot() }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootPairDataReceipt {
    before: RootPairSnapshot, after: RootPairSnapshot,
    first_index: u64, appended: u8, inserted: u8,
}
impl RootPairDataReceipt {
    pub const fn before(&self) -> RootPairSnapshot { self.before }
    pub const fn after(&self) -> RootPairSnapshot { self.after }
    pub const fn first_index(&self) -> u64 { self.first_index }
    pub const fn appended(&self) -> u8 { self.appended }
    pub const fn inserted_nullifiers(&self) -> u8 { self.inserted }
}
impl LocalRootPairData {
    pub fn new(chain: ChainId) -> Self {
        Self { chain, revision: 0, public: LocalPublicStorage::new(chain),
            origins: OriginFrontier::new(chain) }
    }
    pub fn snapshot(&self) -> Result<RootPairSnapshot, RootPairDataError> {
        let public = self.public.snapshot();
        let origins = self.origins.snapshot();
        if public.chain_id() != self.chain || origins.chain_id() != self.chain
            || public.commitment_count() != origins.leaf_count()
            || origins.leaf_count() > ORIGIN_CAPACITY
        { return Err(RootPairDataError::StateInvariant); }
        Ok(RootPairSnapshot {
            chain: self.chain, revision: self.revision,
            commitment_count: public.commitment_count(), commitment_root: public.commitment_root(),
            nullifier_count: public.nullifier_count(), nullifier_root: public.nullifier_root(),
            origin_count: origins.leaf_count(), origin_root: origins.root(),
        })
    }
    /// Preview the paired store update against `before` on a discarded copy.
    fn preview_public_effect(&self, before: &RootPairSnapshot, commitments: &[Digest64],
        insertions: &[NullifierInsertion<'_>]) -> Result<crate::PublicStorageSnapshot, RootPairDataError>
    {
        if self.snapshot()? != *before {
            return Err(RootPairDataError::StalePredecessor);
        }
        let mut work = self.public.staging_copy();
        let observation = work.store_batch(commitments, insertions).map_err(RootPairDataError::Public)?;
        Ok(observation.after())
    }

    /// Derive the nonmembership paths from untrusted node records and verify them through the
    /// state accumulator.
    pub fn preview_indexed_effect(&self, before: &RootPairSnapshot, commitments: &[Digest64],
        keys: &[Digest64], nodes: &mut crate::NullifierNodeFile)
        -> Result<crate::PublicStorageSnapshot, IndexedEffectError>
    {
        let current = self.snapshot().map_err(IndexedEffectError::State)?;
        if current != *before {
            return Err(IndexedEffectError::State(RootPairDataError::StalePredecessor));
        }
        if commitments.is_empty() || commitments.len() > MAX_FRONTIER_BATCH {
            return Err(IndexedEffectError::State(RootPairDataError::InvalidBatch));
        }
        let paths = nodes.paths(&self.chain, current.nullifier_root, keys)
            .map_err(IndexedEffectError::Nodes)?;
        let mut insertions: [NullifierInsertion<'_>; MAX_NULLIFIER_BATCH] =
            std::array::from_fn(|_| NullifierInsertion::new([0; 64], &[]));
        for ((slot, key), path) in insertions.iter_mut().zip(keys).zip(&paths) {
            *slot = NullifierInsertion::new(*key, path.as_slice());
        }
        self.preview_public_effect(before, commitments, &insertions[..keys.len()])
            .map_err(IndexedEffectError::State)
    }

    #[cfg(test)]
    fn staging_copy(&self) -> Self {
        Self { chain: self.chain, revision: self.revision,
            public: self.public.staging_copy(), origins: self.origins.staging_copy() }
    }

    /// Stage an update on `expected`. Each public leaf takes the full note commitment of the
    /// origin record at the same index; the origin leaf hash is never substituted.
    #[cfg(test)]
    pub(crate) fn prepare_data(&self, expected: &RootPairSnapshot, records: &[OriginRecord],
        insertions: &[NullifierInsertion<'_>]) -> Result<StagedRootPairData, RootPairDataError>
    {
        let before = self.snapshot()?;
        if before != *expected { return Err(RootPairDataError::StalePredecessor); }
        if records.is_empty() || records.len() > MAX_ORIGIN_BATCH
            || records.len() > MAX_FRONTIER_BATCH || insertions.is_empty()
            || insertions.len() > MAX_NULLIFIER_BATCH
        { return Err(RootPairDataError::InvalidBatch); }
        let next_revision = self.revision.checked_add(1).ok_or(RootPairDataError::RevisionOverflow)?;
        let expected_commitments = before.commitment_count.checked_add(records.len() as u64)
            .ok_or(RootPairDataError::StateInvariant)?;
        let expected_nullifiers = before.nullifier_count.checked_add(insertions.len() as u64)
            .ok_or(RootPairDataError::StateInvariant)?;
        let mut next = self.staging_copy();
        next.origins.append_batch(records).map_err(RootPairDataError::Origin)?;
        let mut commitments = [[0; 64]; MAX_FRONTIER_BATCH];
        for (slot, record) in commitments.iter_mut().zip(records) {
            *slot = record.note_commitment();
        }
        let public = next.public.store_batch(&commitments[..records.len()], insertions)
            .map_err(RootPairDataError::Public)?;
        if public.first_commitment_index() != before.commitment_count
            || public.after().commitment_count() != expected_commitments
            || public.after().nullifier_count() != expected_nullifiers
        { return Err(RootPairDataError::StateInvariant); }
        next.revision = next_revision;
        let after = next.snapshot()?;
        if after.origin_count != expected_commitments || after.commitment_count != expected_commitments
            || after.nullifier_count != expected_nullifiers
        { return Err(RootPairDataError::StateInvariant); }
        Ok(StagedRootPairData { before, next,
            appended: records.len() as u8, inserted: insertions.len() as u8 })
    }

    /// Publish both staged stores at once, or change nothing.
    #[cfg(test)]
    pub(crate) fn publish_data(&mut self, staged: StagedRootPairData)
        -> Result<RootPairDataReceipt, RootPairDataError>
    {
        let before = self.snapshot()?;
        if staged.before != before { return Err(RootPairDataError::StalePredecessor); }
        let after = staged.next.snapshot()?;
        if staged.appended == 0 || usize::from(staged.appended) > MAX_ORIGIN_BATCH
            || staged.inserted == 0 || usize::from(staged.inserted) > MAX_NULLIFIER_BATCH
            || after.chain != before.chain
            || before.revision.checked_add(1) != Some(after.revision)
            || before.commitment_count.checked_add(u64::from(staged.appended)) != Some(after.commitment_count)
            || before.origin_count.checked_add(u64::from(staged.appended)) != Some(after.origin_count)
            || before.nullifier_count.checked_add(u64::from(staged.inserted)) != Some(after.nullifier_count)
        { return Err(RootPairDataError::StateInvariant); }
        let receipt = RootPairDataReceipt { before, after, first_index: before.commitment_count,
            appended: staged.appended, inserted: staged.inserted };
        *self = staged.next;
        Ok(receipt)
    }
}

#[cfg(test)]
#[path = "root_pair_tests.rs"]
mod tests;

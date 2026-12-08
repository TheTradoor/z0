//! Local origin-tree data. Origin claims supplied here are not authenticated history.
use sha3::{Digest, Sha3_512};
use zeroize::Zeroizing;
use crate::{ChainId, Digest64};

pub const ORIGIN_BINDING_VERSION: u16 = 1;
pub const ORIGIN_DEPTH: usize = 32;
pub const ORIGIN_CAPACITY: u64 = 1u64 << ORIGIN_DEPTH;
pub const MAX_ORIGIN_BATCH: usize = 8;
const LEAF_DOMAIN: &[u8] = b"z0.relation.origin-leaf.v1";
const NODE_DOMAIN: &[u8] = b"z0.relation.origin-node.v1";
const EMPTY_DOMAIN: &[u8] = b"z0.relation.origin-empty.v1";
pub const ORIGIN_RECORD_BYTES: usize = 4 + LEAF_DOMAIN.len() + 8 * 4 + 145;

/// A caller's class claim, never a classification made by a validator.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum OriginKindClaim { Ordinary, Reward }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginError { InvalidEncoding, InvalidBatch, ChainMismatch, Capacity, InvalidPath, StateInvariant }

/// Private local data. Construction does not establish any claim's truth.
pub struct OriginRecord {
    chain: ChainId,
    note: Digest64,
    note_version: u16,
    creation_protocol: u32,
    validation_tag: [u8; 32],
    height: u64,
    kind: OriginKindClaim,
}
impl OriginRecord {
    pub fn new(chain: ChainId, note: Digest64, note_version: u16, creation_protocol: u32,
        validation_tag: [u8; 32], height: u64, kind: OriginKindClaim) -> Self {
        Self { chain, note, note_version, creation_protocol, validation_tag, height, kind }
    }
    /// Local private encoding only: never an RPC/public-input or history certificate.
    pub fn private_record(&self) -> Zeroizing<[u8; ORIGIN_RECORD_BYTES]> {
        let mut bytes = Zeroizing::new([0; ORIGIN_RECORD_BYTES]);
        let version = ORIGIN_BINDING_VERSION.to_be_bytes();
        let note_version = self.note_version.to_be_bytes();
        let protocol = self.creation_protocol.to_be_bytes();
        let height = self.height.to_be_bytes();
        let kind = [if self.kind == OriginKindClaim::Ordinary { 0 } else { 1 }];
        let mut at = 0;
        for field in [LEAF_DOMAIN, &version, &self.chain, &self.note, &note_version,
            &protocol, &self.validation_tag, &height, &kind] {
            bytes[at..at + 4].copy_from_slice(&(field.len() as u32).to_be_bytes());
            at += 4;
            bytes[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        bytes
    }
    /// Parse claims with exact framing; this does not authenticate them.
    pub fn from_private_record(bytes: &[u8]) -> Result<Self, OriginError> {
        if bytes.len() != ORIGIN_RECORD_BYTES { return Err(OriginError::InvalidEncoding); }
        let mut reader = RecordReader { bytes, at: 0 };
        if reader.field::<{ LEAF_DOMAIN.len() }>()?.as_slice() != LEAF_DOMAIN
            || u16::from_be_bytes(reader.field()?) != ORIGIN_BINDING_VERSION {
            return Err(OriginError::InvalidEncoding);
        }
        let chain = reader.field()?;
        let note = reader.field()?;
        let note_version = u16::from_be_bytes(reader.field()?);
        let creation_protocol = u32::from_be_bytes(reader.field()?);
        let validation_tag = reader.field()?;
        let height = u64::from_be_bytes(reader.field()?);
        let kind = match reader.field::<1>()?[0] {
            0 => OriginKindClaim::Ordinary, 1 => OriginKindClaim::Reward,
            _ => return Err(OriginError::InvalidEncoding),
        };
        if reader.at != bytes.len() { return Err(OriginError::InvalidEncoding); }
        Ok(Self::new(chain, note, note_version, creation_protocol, validation_tag, height, kind))
    }
    /// Whether this record belongs to the given note: every field the opening determines must
    /// match. Tag, height and class stay claims until the origin tree vouches for them.
    pub(crate) fn matches_note(&self, chain: &ChainId, note: &Digest64, note_version: u16,
        creation_protocol: u32) -> bool {
        self.chain == *chain && self.note == *note && self.note_version == note_version
            && self.creation_protocol == creation_protocol
    }
    pub(crate) const fn claimed_kind(&self) -> OriginKindClaim { self.kind }
    pub(crate) const fn claimed_height(&self) -> u64 { self.height }
    /// Full note commitment for paired local DATA storage, not the origin leaf hash.
    #[cfg(test)]
    pub(crate) const fn note_commitment(&self) -> Digest64 { self.note }
    pub fn commitment(&self) -> Digest64 {
        let bytes = self.private_record();
        Sha3_512::digest(&bytes[..]).into()
    }
    /// Local tree binding only. No supplied root, history verdict, or spend token.
    pub fn check_inclusion(&self, snapshot: &OriginSnapshot, index: u64,
        siblings: &[Digest64]) -> Result<(), OriginError> {
        if self.chain != snapshot.chain || siblings.len() != ORIGIN_DEPTH
            || snapshot.count > ORIGIN_CAPACITY || index >= snapshot.count {
            return Err(OriginError::InvalidPath);
        }
        let mut value = self.commitment();
        for (level, sibling) in siblings.iter().enumerate() {
            value = if (index >> level) & 1 == 0 {
                parent(&snapshot.chain, level, &value, sibling)
            } else { parent(&snapshot.chain, level, sibling, &value) };
        }
        if value != snapshot.root { return Err(OriginError::InvalidPath); }
        Ok(())
    }
}

#[cfg(all(test, not(z0_root_pair_tests)))]
mod tests {
    use super::*;

    fn record(value: u8) -> OriginRecord {
        OriginRecord::new([17; 32], [value; 64], 2, 7, [34; 32], 10079 + u64::from(value), OriginKindClaim::Ordinary)
    }
    fn copied(r: &OriginRecord) -> OriginRecord {
        OriginRecord::new(r.chain, r.note, r.note_version, r.creation_protocol, r.validation_tag, r.height, r.kind)
    }
    // Literal field headers and order are independent of the production encoder.
    fn expected_record(r: &OriginRecord) -> Vec<u8> {
        let mut bytes = vec![0, 0, 0, 26];
        bytes.extend_from_slice(b"z0.relation.origin-leaf.v1");
        bytes.extend_from_slice(&[0, 0, 0, 2, 0, 1]);
        bytes.extend_from_slice(&[0, 0, 0, 32]); bytes.extend_from_slice(&r.chain);
        bytes.extend_from_slice(&[0, 0, 0, 64]); bytes.extend_from_slice(&r.note);
        bytes.extend_from_slice(&[0, 0, 0, 2]); bytes.extend_from_slice(&r.note_version.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 4]); bytes.extend_from_slice(&r.creation_protocol.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 32]); bytes.extend_from_slice(&r.validation_tag);
        bytes.extend_from_slice(&[0, 0, 0, 8]); bytes.extend_from_slice(&r.height.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 1, if r.kind == OriginKindClaim::Ordinary { 0 } else { 1 }]);
        bytes
    }
    fn reference_hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(domain.len() as u32).to_be_bytes()); bytes.extend_from_slice(domain);
        for field in fields { bytes.extend_from_slice(&(field.len() as u32).to_be_bytes()); bytes.extend_from_slice(field); }
        Sha3_512::digest(&bytes).into()
    }
    fn reference_parent(chain: &ChainId, level: usize, a: &Digest64, b: &Digest64) -> Digest64 {
        reference_hash(b"z0.relation.origin-node.v1", &[&[0, 1], chain, &(level as u16).to_be_bytes(), a, b])
    }
    fn empties(chain: &ChainId) -> [Digest64; 33] {
        let mut empty = [[0; 64]; 33];
        empty[0] = reference_hash(b"z0.relation.origin-empty.v1", &[&[0, 1], chain]);
        for level in 0..32 { empty[level + 1] = reference_parent(chain, level, &empty[level], &empty[level]); }
        empty
    }
    fn reference(records: &[OriginRecord], index: usize) -> (Digest64, [Digest64; 32]) {
        assert!(records.len() <= 8);
        let empty = empties(&[17; 32]);
        let mut nodes: Vec<Digest64> = records.iter().map(|r| Sha3_512::digest(expected_record(r)).into()).collect();
        let mut path = [[0; 64]; 32]; let mut cursor = index;
        for level in 0..32 {
            path[level] = nodes.get(cursor ^ 1).copied().unwrap_or(empty[level]);
            let mut parents = Vec::new();
            for left in (0..nodes.len()).step_by(2) {
                parents.push(reference_parent(&[17; 32], level, &nodes[left], nodes.get(left + 1).unwrap_or(&empty[level])));
            }
            nodes = parents; cursor >>= 1;
        }
        (nodes.first().copied().unwrap_or(empty[32]), path)
    }
    #[test]
    fn record_matches_independent_vector() {
        for kind in [OriginKindClaim::Ordinary, OriginKindClaim::Reward] {
            let mut r = record(3); r.kind = kind;
            r.height = 0x0102030405060708; r.creation_protocol = 0x10203040; r.note_version = 0x5060;
            let bytes = expected_record(&r);
            assert_eq!(bytes.len(), 207);
            assert_eq!(&r.private_record()[..], bytes.as_slice());
            let expected: Digest64 = Sha3_512::digest(&bytes).into();
            assert_eq!(r.commitment(), expected);
            let decoded = OriginRecord::from_private_record(&bytes).expect("canonical claim");
            assert_eq!(&decoded.private_record()[..], bytes.as_slice());
        }
    }
    #[test]
    fn record_decoder_rejects_noncanonical() {
        let bytes = expected_record(&record(1));
        for length in 0..bytes.len() { assert!(OriginRecord::from_private_record(&bytes[..length]).is_err()); }
        let mut suffix = bytes.clone(); suffix.push(0); assert!(OriginRecord::from_private_record(&suffix).is_err());
        for (index, value) in [(4, b'X'), (35, 2), (39, 31), (206, 2)] {
            let mut bad = bytes.clone(); bad[index] = value;
            assert!(OriginRecord::from_private_record(&bad).is_err());
        }
    }
    #[test]
    fn all_creation_fields_change_commitment() {
        let base = record(2); let digest = base.commitment();
        for change in 0..8 {
            let mut changed = copied(&base);
            match change {
                0 => changed.chain[31] ^= 1, 1 => changed.note[63] ^= 1,
                2 => changed.note_version ^= 1, 3 => changed.creation_protocol ^= 1,
                4 => changed.validation_tag[31] ^= 1, 5 => changed.height ^= 1u64 << 63,
                6 => changed.kind = OriginKindClaim::Reward, _ => changed.note[32] ^= 1,
            }
            assert!(changed.commitment() != digest);
        }
    }
    #[test]
    fn origin_claims_do_not_confer_maturity() {
        let mut tree = OriginFrontier::new([17; 32]);
        let mut values = [record(0), record(1), record(2)];
        for (r, height) in values.iter_mut().zip([10079, 10080, 10081]) { r.height = height; r.kind = OriginKindClaim::Reward; }
        assert!(values[0].commitment() != values[1].commitment());
        assert!(values[1].commitment() != values[2].commitment());
        // All claims can be stored; this API makes no maturity or history decision.
        assert_eq!(tree.append_batch(&values).expect("claims only").leaf_count(), 3);
        let mut arbitrary = record(4); arbitrary.note_version = 0; arbitrary.creation_protocol = 0;
        arbitrary.height = u64::MAX;
        assert!(OriginRecord::from_private_record(&arbitrary.private_record()[..]).is_ok());
    }
    #[test]
    fn empty_and_occupied_trees_match_reference() {
        let mut tree = OriginFrontier::new([17; 32]);
        assert_eq!(tree.snapshot().root(), reference(&[], 0).0);
        let mut values = Vec::new();
        for value in 0..8 { values.push(record(value)); tree.append_batch(core::slice::from_ref(values.last().unwrap())).unwrap();
            assert_eq!(tree.snapshot().root(), reference(&values, 0).0); }
        let zero = record(0);
        assert!(zero.commitment() != empties(&[17; 32])[0]);
    }
    #[test]
    fn inclusion_requires_exact_occupied_position() {
        let values = [record(1), record(2), record(3)]; let mut tree = OriginFrontier::new([17; 32]);
        let empty = tree.snapshot(); let snapshot = tree.append_batch(&values).unwrap();
        for index in 0..3 { let (root, path) = reference(&values, index);
            assert_eq!(root, snapshot.root()); assert!(values[index].check_inclusion(&snapshot, index as u64, &path).is_ok());
            assert!(values[index].check_inclusion(&empty, index as u64, &path).is_err());
            assert!(values[index].check_inclusion(&snapshot, 3, &path).is_err());
            assert!(values[index].check_inclusion(&snapshot, index as u64, &path[..31]).is_err());
            let mut extra = path.to_vec(); extra.push([0; 64]);
            assert!(values[index].check_inclusion(&snapshot, index as u64, &extra).is_err()); }
    }
    #[test]
    fn tampered_inclusion_rejects() {
        let values = [record(1), record(2)]; let mut tree = OriginFrontier::new([17; 32]);
        let snapshot = tree.append_batch(&values).unwrap(); let (_, path) = reference(&values, 0);
        let mut bad = path; bad[17][63] ^= 1;
        assert!(values[0].check_inclusion(&snapshot, 0, &bad).is_err());
        assert!(values[0].check_inclusion(&snapshot, 1, &path).is_err());
        let mut changed = copied(&values[0]); changed.height += 1;
        assert!(changed.check_inclusion(&snapshot, 0, &path).is_err());
        // Private mismatched-context fixture with valid occupancy and path/root binding.
        let mut wrong = tree.snapshot(); wrong.chain = [18; 32];
        let mut wrong_value = values[0].commitment();
        for (level, sibling) in path.iter().enumerate() {
            wrong_value = reference_parent(&wrong.chain, level, &wrong_value, sibling);
        }
        wrong.root = wrong_value;
        assert_eq!(wrong.leaf_count(), 2);
        assert_eq!(values[0].check_inclusion(&wrong, 0, &path), Err(OriginError::InvalidPath));
        let mut wrong_root = tree.snapshot(); wrong_root.root[63] ^= 1;
        assert!(values[0].check_inclusion(&wrong_root, 0, &path).is_err());
    }
    #[test]
    fn batch_matches_sequential_reference() {
        let values: Vec<_> = (0..8).map(record).collect();
        let mut batch = OriginFrontier::new([17; 32]); let mut sequential = OriginFrontier::new([17; 32]);
        batch.append_batch(&values).unwrap();
        for r in &values { sequential.append_batch(core::slice::from_ref(r)).unwrap(); }
        assert_eq!(batch.snapshot().root(), sequential.snapshot().root());
        assert_eq!(batch.snapshot().root(), reference(&values, 0).0);
        assert_eq!(batch.snapshot().chain_id(), [17; 32]); assert_eq!(batch.snapshot().leaf_count(), 8);
    }
    #[test]
    fn invalid_batches_preserve_entire_state() {
        let mut tree = OriginFrontier::new([17; 32]); tree.append_batch(&[record(1)]).unwrap();
        let before = (tree.chain, tree.count, tree.root, tree.branches, tree.empty);
        assert!(tree.append_batch(&[]).is_err());
        let nine: Vec<_> = (0..9).map(record).collect(); assert!(tree.append_batch(&nine).is_err());
        let mut wrong = record(3); wrong.chain[31] ^= 1;
        assert!(tree.append_batch(&[record(2), wrong]).is_err());
        assert!((tree.chain, tree.count, tree.root, tree.branches, tree.empty) == before);

        tree.append_batch(&[record(2), record(3)]).unwrap();
        // A private malformed carry fixture, not an imported tree or history.
        tree.branches[1] = None;
        let before = (tree.chain, tree.count, tree.root, tree.branches, tree.empty);
        assert_eq!(tree.count, 3);
        assert!(tree.branches[0].is_some());
        let mut probe = OriginFrontier { chain: tree.chain, count: tree.count, root: tree.root,
            branches: tree.branches, empty: tree.empty };
        assert_eq!(probe.append_one(record(4).commitment()), Err(OriginError::StateInvariant));
        // The first carry was consumed before the second missing branch refused.
        assert!(probe.branches[0].is_none());
        assert_eq!(probe.count, tree.count);
        assert_eq!(probe.root, tree.root);
        assert_eq!(tree.append_batch(&[record(4)]).err(), Some(OriginError::StateInvariant));
        assert!((tree.chain, tree.count, tree.root, tree.branches, tree.empty) == before);
    }
    #[test]
    fn last_leaf_carry_and_capacity_are_checked() {
        let mut tree = OriginFrontier::new([17; 32]);
        tree.count = ORIGIN_CAPACITY - 1;
        let mut path = [[0; 64]; 32];
        for (level, sibling) in path.iter_mut().enumerate() { *sibling = [level as u8 + 1; 64]; tree.branches[level] = Some(*sibling); }
        // An internal algebraic carry fixture, not a public imported state/history.
        let last = record(7); let mut expected: Digest64 = Sha3_512::digest(expected_record(&last)).into();
        for (level, sibling) in path.iter().enumerate() { expected = reference_parent(&[17; 32], level, sibling, &expected); }
        let snapshot = tree.append_batch(core::slice::from_ref(&last)).unwrap();
        assert_eq!(snapshot.root(), expected); assert_eq!(snapshot.leaf_count(), ORIGIN_CAPACITY);
        assert!(last.check_inclusion(&snapshot, ORIGIN_CAPACITY - 1, &path).is_ok());
        let before = (tree.count, tree.root, tree.branches);
        assert!(tree.append_batch(core::slice::from_ref(&last)).is_err());
        assert!((tree.count, tree.root, tree.branches) == before);
        tree.count = u64::MAX;
        assert!(tree.append_batch(core::slice::from_ref(&last)).is_err());
        assert_eq!(tree.count, u64::MAX);
    }
}
struct RecordReader<'a> { bytes: &'a [u8], at: usize }
impl RecordReader<'_> {
    fn field<const N: usize>(&mut self) -> Result<[u8; N], OriginError> {
        let header = self.at.checked_add(4).ok_or(OriginError::InvalidEncoding)?;
        let size = self.bytes.get(self.at..header).ok_or(OriginError::InvalidEncoding)?;
        if u32::from_be_bytes(size.try_into().map_err(|_| OriginError::InvalidEncoding)?) != N as u32 {
            return Err(OriginError::InvalidEncoding);
        }
        let end = header.checked_add(N).ok_or(OriginError::InvalidEncoding)?;
        let result = self.bytes.get(header..end).ok_or(OriginError::InvalidEncoding)?;
        self.at = end;
        result.try_into().map_err(|_| OriginError::InvalidEncoding)
    }
}
fn framed_hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut hash = Sha3_512::new();
    for field in core::iter::once(domain).chain(fields.iter().copied()) {
        hash.update((field.len() as u32).to_be_bytes()); hash.update(field);
    }
    hash.finalize().into()
}
fn parent(chain: &ChainId, level: usize, left: &Digest64, right: &Digest64) -> Digest64 {
    framed_hash(NODE_DOMAIN, &[&ORIGIN_BINDING_VERSION.to_be_bytes(), chain,
        &(level as u16).to_be_bytes(), left, right])
}

/// Owned local data tree, created empty. It does not authenticate chain history.
#[derive(Clone)]
pub struct OriginFrontier {
    chain: ChainId, count: u64, root: Digest64,
    branches: [Option<Digest64>; ORIGIN_DEPTH],
    empty: [Digest64; ORIGIN_DEPTH + 1],
}
pub struct OriginSnapshot { chain: ChainId, count: u64, root: Digest64 }
impl OriginSnapshot {
    /// Expected snapshot values, which the caller must take from authenticated node state.
    pub(crate) fn from_expected_context(chain: ChainId, count: u64, root: Digest64) -> Result<Self, OriginError> {
        if count > ORIGIN_CAPACITY { return Err(OriginError::Capacity); }
        Ok(Self { chain, count, root })
    }
    pub fn chain_id(&self) -> ChainId { self.chain }
    pub fn leaf_count(&self) -> u64 { self.count }
    pub fn root(&self) -> Digest64 { self.root }
}
impl OriginFrontier {
    pub fn new(chain: ChainId) -> Self {
        let mut empty = [[0; 64]; ORIGIN_DEPTH + 1];
        empty[0] = framed_hash(EMPTY_DOMAIN, &[&ORIGIN_BINDING_VERSION.to_be_bytes(), &chain]);
        for level in 0..ORIGIN_DEPTH { empty[level + 1] = parent(&chain, level, &empty[level], &empty[level]); }
        Self { chain, count: 0, root: empty[ORIGIN_DEPTH], branches: [None; ORIGIN_DEPTH], empty }
    }
    #[cfg(test)]
    pub(crate) fn staging_copy(&self) -> Self {
        Self { chain: self.chain, count: self.count, root: self.root,
            branches: self.branches, empty: self.empty }
    }
    /// Count, branches and root, for [`Self::from_parts`].
    pub fn parts(&self) -> (u64, [Option<Digest64>; ORIGIN_DEPTH], Digest64) {
        (self.count, self.branches, self.root)
    }
    /// The frontier with these parts; `None` unless the branches give the root.
    pub fn from_parts(chain: ChainId, count: u64, branches: [Option<Digest64>; ORIGIN_DEPTH], root: Digest64) -> Option<Self> {
        if count > ORIGIN_CAPACITY { return None; }
        let mut f = Self::new(chain);
        f.count = count;
        f.branches = branches;
        f.root = root;
        if count == ORIGIN_CAPACITY { return Some(f); }
        let mut r = f.empty[0];
        for level in 0..ORIGIN_DEPTH {
            r = if (count >> level) & 1 == 1 {
                parent(&chain, level, &f.branches[level]?, &r)
            } else { parent(&chain, level, &r, &f.empty[level]) };
        }
        (r == root).then_some(f)
    }
    pub fn snapshot(&self) -> OriginSnapshot {
        OriginSnapshot { chain: self.chain, count: self.count, root: self.root }
    }
    /// Append unverified claims atomically as DATA; no eligibility/maturity is inferred.
    pub fn append_batch(&mut self, records: &[OriginRecord]) -> Result<OriginSnapshot, OriginError> {
        if records.is_empty() || records.len() > MAX_ORIGIN_BATCH { return Err(OriginError::InvalidBatch); }
        if records.iter().any(|record| record.chain != self.chain) { return Err(OriginError::ChainMismatch); }
        let final_count = self.count.checked_add(records.len() as u64).ok_or(OriginError::Capacity)?;
        if final_count > ORIGIN_CAPACITY { return Err(OriginError::Capacity); }
        let mut staged = Self { chain: self.chain, count: self.count, root: self.root,
            branches: self.branches, empty: self.empty };
        for record in records { staged.append_one(record.commitment())?; }
        *self = staged;
        Ok(self.snapshot())
    }
    fn append_one(&mut self, mut value: Digest64) -> Result<(), OriginError> {
        let mut index = self.count;
        for level in 0..ORIGIN_DEPTH {
            if index & 1 == 0 { self.branches[level] = Some(value); break; }
            let left = self.branches[level].take().ok_or(OriginError::StateInvariant)?;
            value = parent(&self.chain, level, &left, &value); index >>= 1;
        }
        self.count = self.count.checked_add(1).ok_or(OriginError::Capacity)?;
        if self.count == ORIGIN_CAPACITY { self.root = value; return Ok(()); }
        let mut root = self.empty[0];
        for level in 0..ORIGIN_DEPTH {
            root = if (self.count >> level) & 1 == 1 {
                parent(&self.chain, level, &self.branches[level].ok_or(OriginError::StateInvariant)?, &root)
            } else { parent(&self.chain, level, &root, &self.empty[level]) };
        }
        self.root = root; Ok(())
    }
}

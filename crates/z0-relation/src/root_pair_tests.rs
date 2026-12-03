use super::*;
use std::collections::BTreeMap;
use sha3::{Digest, Sha3_512};
use crate::{merkle_leaf, merkle_parent, NullifierError, OriginKindClaim, FRONTIER_DEPTH, NULLIFIER_DEPTH};

const CHAIN: ChainId = [63; 32];
fn key(value: u8) -> Digest64 { let mut key = [0; 64]; key[63] = value; key }
fn record(value: u8, kind: OriginKindClaim, height: u64) -> OriginRecord {
    OriginRecord::new(CHAIN, [value; 64], 2, 7, [64; 32], height, kind)
}
fn reference_hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    bytes.extend_from_slice(domain);
    for field in fields {
        bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    Sha3_512::digest(&bytes).into()
}
fn expected_binding(snapshot: &RootPairSnapshot) -> Digest64 {
    reference_hash(b"z0.relation.root-pair-data.v1", &[
        &[0, 1], &snapshot.chain_id(), &snapshot.revision().to_be_bytes(),
        &snapshot.commitment_count().to_be_bytes(), &snapshot.commitment_root(),
        &snapshot.nullifier_count().to_be_bytes(), &snapshot.nullifier_root(),
        &snapshot.origin_count().to_be_bytes(), &snapshot.origin_root(),
    ])
}
fn commitment_root(notes: &[Digest64]) -> Digest64 {
    let mut layer: Vec<_> = notes.iter().map(|note| merkle_leaf(&CHAIN, note)).collect();
    let mut empty = merkle_leaf(&CHAIN, &[0; 64]);
    for _ in 0..FRONTIER_DEPTH {
        if layer.len() % 2 != 0 { layer.push(empty); }
        layer = layer.chunks_exact(2).map(|pair| merkle_parent(&CHAIN, &pair[0], &pair[1])).collect();
        empty = merkle_parent(&CHAIN, &empty, &empty);
    }
    layer.first().copied().unwrap_or(empty)
}
fn origin_root(records: &[OriginRecord]) -> Digest64 {
    let mut layer: Vec<Digest64> = records.iter().map(|record|
        Sha3_512::digest(&record.private_record()[..]).into()).collect();
    let mut empty = reference_hash(b"z0.relation.origin-empty.v1", &[&[0, 1], &CHAIN]);
    for level in 0..32u16 {
        if layer.len() % 2 != 0 { layer.push(empty); }
        layer = layer.chunks_exact(2).map(|pair| reference_hash(
            b"z0.relation.origin-node.v1",
            &[&[0, 1], &CHAIN, &level.to_be_bytes(), &pair[0], &pair[1]])).collect();
        empty = reference_hash(b"z0.relation.origin-node.v1",
            &[&[0, 1], &CHAIN, &level.to_be_bytes(), &empty, &empty]);
    }
    layer.first().copied().unwrap_or(empty)
}
// Independent iterative sparse tree with complete512-bit prefixes, at most8keys.
fn nullifiers(chain: &ChainId, occupied: &[Digest64], query: Option<Digest64>)
    -> (Digest64, Vec<Digest64>)
{
    assert!(occupied.len() <= 8);
    let mut empty = [[0; 64]; NULLIFIER_DEPTH + 1];
    empty[0] = reference_hash(b"z0.relation.nullifier-empty.v1", &[chain]);
    for height in 0..NULLIFIER_DEPTH {
        empty[height + 1] = reference_hash(b"z0.relation.nullifier-node.v1",
            &[chain, &(height as u16).to_be_bytes(), &empty[height], &empty[height]]);
    }
    let mut nodes = BTreeMap::new();
    for value in occupied {
        assert!(nodes.insert(*value, reference_hash(
            b"z0.relation.nullifier-occupied.v1", &[chain, value])).is_none());
    }
    let mut prefix = query.unwrap_or([0; 64]);
    let mut path = Vec::with_capacity(if query.is_some() { NULLIFIER_DEPTH } else { 0 });
    for height in 0..NULLIFIER_DEPTH {
        let bit = NULLIFIER_DEPTH - 1 - height;
        let byte = bit / 8;
        let mask = 1u8 << (7 - bit % 8);
        if query.is_some() {
            let mut sibling = prefix; sibling[byte] ^= mask;
            path.push(*nodes.get(&sibling).unwrap_or(&empty[height]));
            prefix[byte] &= !mask;
        }
        let mut next = BTreeMap::new();
        for prefix in nodes.keys() {
            let mut left = *prefix; left[byte] &= !mask;
            if next.contains_key(&left) { continue; }
            let mut right = left; right[byte] |= mask;
            let parent = reference_hash(b"z0.relation.nullifier-node.v1", &[
                chain, &(height as u16).to_be_bytes(),
                nodes.get(&left).unwrap_or(&empty[height]), nodes.get(&right).unwrap_or(&empty[height])]);
            next.insert(left, parent);
        }
        nodes = next;
    }
    (*nodes.get(&[0; 64]).unwrap_or(&empty[NULLIFIER_DEPTH]), path)
}
fn sequential_paths(keys: &[Digest64]) -> Vec<Vec<Digest64>> {
    keys.iter().enumerate().map(|(index, query)| nullifiers(&CHAIN, &keys[..index], Some(*query)).1).collect()
}
fn insertions<'a>(keys: &[Digest64], paths: &'a [Vec<Digest64>]) -> Vec<NullifierInsertion<'a>> {
    keys.iter().zip(paths).map(|(key, path)| NullifierInsertion::new(*key, path)).collect()
}

#[test]
fn max() {
    let mut owner = LocalRootPairData::new(CHAIN);
    let before = owner.snapshot().unwrap();
    assert_eq!(before.binding(), expected_binding(&before));
    assert_eq!(before.commitment_root(), commitment_root(&[]));
    assert_eq!(before.origin_root(), origin_root(&[]));
    assert_eq!(before.nullifier_root(), nullifiers(&CHAIN, &[], None).0);
    let records = [
        record(71, OriginKindClaim::Ordinary, 10_079),
        record(72, OriginKindClaim::Reward, 10_080),
    ];
    let keys = [key(0)];
    let paths = sequential_paths(&keys);
    let staged = owner.prepare_data(&before, &records, &insertions(&keys, &paths)).unwrap();
    assert_eq!(staged.before(), before);
    assert_eq!(owner.snapshot().unwrap(), before);
    let after = staged.after().unwrap();
    assert_eq!(after.commitment_root(), commitment_root(&[[71; 64], [72; 64]]));
    assert_eq!(after.origin_root(), origin_root(&records));
    assert_ne!(after.commitment_root(), commitment_root(&[records[0].commitment(), records[1].commitment()]));
    let receipt = owner.publish_data(staged).unwrap();
    assert_eq!(receipt.before(), before);
    assert_eq!(receipt.after(), after);
    assert_eq!((receipt.first_index(), receipt.appended(), receipt.inserted_nullifiers()), (0, 2, 1));
    assert_eq!((after.revision(), after.commitment_count(), after.origin_count(), after.nullifier_count()), (1, 2, 2, 1));
    assert_eq!(after.binding(), expected_binding(&after));
    // Both kinds are stored as claims; no maturity or historical truth is inferred.
    assert_eq!(owner.snapshot().unwrap(), after);

    let records: Vec<_> = (0..8).map(|i| record(i + 80, OriginKindClaim::Reward, u64::MAX)).collect();
    let keys: Vec<_> = (0..8).map(key).collect();
    let paths = sequential_paths(&keys);
    let mut maximum = LocalRootPairData::new(CHAIN);
    let initial = maximum.snapshot().unwrap();
    let staged = maximum.prepare_data(&initial, &records, &insertions(&keys, &paths)).unwrap();
    maximum.publish_data(staged).unwrap();
    let snapshot = maximum.snapshot().unwrap();
    let notes: Vec<_> = (80..88).map(|i| [i; 64]).collect();
    assert_eq!(snapshot.commitment_root(), commitment_root(&notes));
    assert_eq!(snapshot.origin_root(), origin_root(&records));
    assert_eq!(snapshot.nullifier_root(), nullifiers(&CHAIN, &keys, None).0);
    assert_eq!((snapshot.commitment_count(), snapshot.origin_count(), snapshot.nullifier_count()), (8, 8, 8));
}

#[test]
fn src() {
    let owner = LocalRootPairData::new(CHAIN);
    let before = owner.snapshot().unwrap();
    let records = [record(91, OriginKindClaim::Ordinary, 0)];
    let path = nullifiers(&CHAIN, &[], Some(key(0))).1;
    for fault in 0..8 {
        let mut bad = before;
        match fault {
            0 => bad.commitment_root[63] ^= 1, 1 => bad.nullifier_root[63] ^= 1,
            2 => bad.origin_root[63] ^= 1, 3 => bad.revision += 1,
            4 => bad.chain[31] ^= 1, 5 => bad.commitment_count += 1,
            6 => bad.nullifier_count += 1, _ => bad.origin_count += 1,
        }
        assert_ne!(bad.binding(), before.binding());
        assert_eq!(owner.prepare_data(&bad, &records, &[NullifierInsertion::new(key(0), &path)]).err(),
            Some(RootPairDataError::StalePredecessor));
        assert_eq!(owner.snapshot().unwrap(), before);
    }
    assert_eq!(owner.prepare_data(&before, &[], &[NullifierInsertion::new(key(0), &path)]).err(),
        Some(RootPairDataError::InvalidBatch));
    assert_eq!(owner.prepare_data(&before, &records, &[]).err(), Some(RootPairDataError::InvalidBatch));
    let nine: Vec<_> = (0..9).map(|i| record(i, OriginKindClaim::Ordinary, 0)).collect();
    assert_eq!(owner.prepare_data(&before, &nine, &[NullifierInsertion::new(key(0), &path)]).err(),
        Some(RootPairDataError::InvalidBatch));
    let nine_nf: Vec<_> = (0..9).map(|_| NullifierInsertion::new(key(0), &path)).collect();
    assert_eq!(owner.prepare_data(&before, &records, &nine_nf).err(), Some(RootPairDataError::InvalidBatch));
    let wrong = [OriginRecord::new([62; 32], [92; 64], 2, 7, [64; 32], 0, OriginKindClaim::Reward)];
    assert_eq!(owner.prepare_data(&before, &wrong, &[NullifierInsertion::new(key(0), &path)]).err(),
        Some(RootPairDataError::Origin(OriginError::ChainMismatch)));
    assert_eq!(owner.snapshot().unwrap(), before);

    let mut overflow = LocalRootPairData::new(CHAIN);
    overflow.revision = u64::MAX; // Private boundary fixture, no restore API.
    let before = overflow.snapshot().unwrap();
    assert_eq!(overflow.prepare_data(&before, &records, &[NullifierInsertion::new(key(0), &path)]).err(),
        Some(RootPairDataError::RevisionOverflow));
    assert_eq!(overflow.snapshot().unwrap(), before);
    let mut misaligned = LocalRootPairData::new(CHAIN);
    misaligned.origins.append_batch(&records).unwrap(); // Private malformed owner fixture.
    assert_eq!(misaligned.snapshot(), Err(RootPairDataError::StateInvariant));
}

#[test]
fn bad() {
    let owner = LocalRootPairData::new(CHAIN);
    let before = owner.snapshot().unwrap();
    let records = [record(101, OriginKindClaim::Ordinary, 0), record(102, OriginKindClaim::Reward, 0)];
    let first = nullifiers(&CHAIN, &[], Some(key(0))).1;
    let stale_second = nullifiers(&CHAIN, &[], Some(key(1))).1;
    // Prove the earlier origin stage and public append are individually valid.
    let mut origin_probe = owner.origins.staging_copy();
    origin_probe.append_batch(&records).unwrap();
    assert_eq!(origin_probe.snapshot().leaf_count(), 2);
    let mut public_probe = owner.public.staging_copy();
    public_probe.store_batch(&[[101; 64], [102; 64]], &[NullifierInsertion::new(key(0), &first)]).unwrap();
    assert_eq!(public_probe.snapshot().commitment_count(), 2);
    let result = owner.prepare_data(&before, &records, &[
        NullifierInsertion::new(key(0), &first), NullifierInsertion::new(key(1), &stale_second)]);
    assert_eq!(result.err(), Some(RootPairDataError::Public(PublicStorageError::Nullifier(NullifierError::InvalidPath))));
    assert_eq!(owner.snapshot().unwrap(), before);
    assert_eq!(owner.public.snapshot().commitment_count(), 0);
    assert_eq!(owner.origins.snapshot().leaf_count(), 0);
    let mut wrong_path = first.clone(); wrong_path[17][63] ^= 1;
    assert!(owner.prepare_data(&before, &records, &[NullifierInsertion::new(key(0), &wrong_path)]).is_err());
    assert_eq!(owner.snapshot().unwrap(), before);
}

#[test]
fn ok() {
    let mut owner = LocalRootPairData::new(CHAIN);
    let initial = owner.snapshot().unwrap();
    let records = [record(111, OriginKindClaim::Ordinary, 0)];
    let p0 = nullifiers(&CHAIN, &[], Some(key(0))).1;
    let p1_empty = nullifiers(&CHAIN, &[], Some(key(1))).1;
    let left = owner.prepare_data(&initial, &records, &[NullifierInsertion::new(key(0), &p0)]).unwrap();
    let right = owner.prepare_data(&initial, &records, &[NullifierInsertion::new(key(1), &p1_empty)]).unwrap();
    owner.publish_data(left).unwrap();
    let current = owner.snapshot().unwrap();
    assert_eq!(owner.publish_data(right).err(), Some(RootPairDataError::StalePredecessor));
    assert_eq!(owner.snapshot().unwrap(), current);
    assert_eq!(owner.prepare_data(&initial, &records, &[NullifierInsertion::new(key(1), &p1_empty)]).err(),
        Some(RootPairDataError::StalePredecessor));
    assert_eq!(owner.snapshot().unwrap(), current);

    let p1 = nullifiers(&CHAIN, &[key(0)], Some(key(1))).1;
    assert_eq!(owner.prepare_data(&current, &records, &[
        NullifierInsertion::new(key(1), &p1), NullifierInsertion::new(key(1), &p1)]).err(),
        Some(RootPairDataError::Public(PublicStorageError::Nullifier(NullifierError::DuplicateNullifier))));
    let occupied = nullifiers(&CHAIN, &[key(0)], Some(key(0))).1;
    assert!(owner.prepare_data(&current, &records, &[NullifierInsertion::new(key(0), &occupied)]).is_err());
    assert!(owner.prepare_data(&current, &records, &[NullifierInsertion::new(key(1), &p1_empty)]).is_err());
    assert_eq!(owner.snapshot().unwrap(), current);
    let valid = owner.prepare_data(&current, &records, &[NullifierInsertion::new(key(1), &p1)]).unwrap();
    let receipt = owner.publish_data(valid).unwrap();
    assert_eq!(receipt.first_index(), 1);
    assert_eq!(receipt.after().revision(), 2);
    assert_eq!(receipt.after().commitment_count(), receipt.after().origin_count());
}

#[test]
fn preview_computes_original_successor_roots_and_preserves_live_owners() {
    let mut owner = LocalRootPairData::new(CHAIN);
    let before = owner.snapshot().unwrap();
    let keys = [key(3), key(7)];
    let paths = sequential_paths(&keys);
    let input = insertions(&keys, &paths);
    let commitments = [[13; 64], [14; 64]];
    let preview = owner.preview_public_effect(&before, &commitments, &input).unwrap();
    assert_eq!(preview.commitment_root(), commitment_root(&commitments));
    assert_eq!(preview.nullifier_root(), nullifiers(&CHAIN, &keys, None).0);
    assert_eq!(owner.snapshot().unwrap(), before);

    let rows = [record(13, OriginKindClaim::Ordinary, 6), record(14, OriginKindClaim::Ordinary, 6)];
    let staged = owner.prepare_data(&before, &rows, &input).unwrap();
    let after = owner.publish_data(staged).unwrap().after();
    assert_eq!(preview.commitment_root(), after.commitment_root());
    assert_eq!(preview.nullifier_root(), after.nullifier_root());
    assert_eq!(owner.preview_public_effect(&before, &commitments, &input),
        Err(RootPairDataError::StalePredecessor));
    assert!(owner.preview_public_effect(&after, &commitments, &input).is_err());
    assert_eq!(owner.snapshot().unwrap(), after);
}

use std::collections::BTreeMap;

use sha3::{Digest, Sha3_512};
use z0_relation::{
    merkle_leaf, merkle_parent, ChainId, Digest64, LocalPublicStorage,
    NullifierError, NullifierInsertion, PublicStorageError, FRONTIER_DEPTH,
    MAX_FRONTIER_BATCH, MAX_NULLIFIER_BATCH, NULLIFIER_DEPTH,
};

const CHAIN: ChainId = [48; 32];

fn key(last: u8) -> Digest64 {
    let mut value = [0; 64];
    value[63] = last;
    value
}

fn reference_hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut hash = Sha3_512::new();
    hash.update((domain.len() as u32).to_be_bytes());
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

// Full bounded layers padded with the empty subtree at each height.
// This does not use the production frontier's carry array or bit walk.
fn reference_commitments(chain: &ChainId, values: &[Digest64]) -> Digest64 {
    assert!(values.len() <= MAX_FRONTIER_BATCH);
    let mut layer: Vec<_> = values.iter().map(|value| merkle_leaf(chain, value)).collect();
    let mut empty = merkle_leaf(chain, &[0; 64]);
    for _ in 0..FRONTIER_DEPTH {
        if layer.len() % 2 != 0 {
            layer.push(empty);
        }
        layer = layer
            .chunks_exact(2)
            .map(|pair| merkle_parent(chain, &pair[0], &pair[1]))
            .collect();
        empty = merkle_parent(chain, &empty, &empty);
    }
    layer.first().copied().unwrap_or(empty)
}

// Iterative byte-prefix sparse tree, independent of production path folding.
fn reference_nullifiers(
    chain: &ChainId,
    keys: &[Digest64],
    query: Option<Digest64>,
) -> (Digest64, Vec<Digest64>) {
    assert!(keys.len() <= MAX_NULLIFIER_BATCH);
    let mut empty = [[0; 64]; NULLIFIER_DEPTH + 1];
    empty[0] = reference_hash(b"z0.relation.nullifier-empty.v1", &[chain]);
    for height in 0..NULLIFIER_DEPTH {
        empty[height + 1] = reference_hash(
            b"z0.relation.nullifier-node.v1",
            &[chain, &(height as u16).to_be_bytes(), &empty[height], &empty[height]],
        );
    }
    let mut nodes = BTreeMap::new();
    for item in keys {
        let leaf = reference_hash(
            b"z0.relation.nullifier-occupied.v1",
            &[chain, item],
        );
        assert!(nodes.insert(*item, leaf).is_none());
    }
    let mut query_prefix = query.unwrap_or([0; 64]);
    let mut path = Vec::with_capacity(if query.is_some() { NULLIFIER_DEPTH } else { 0 });
    for height in 0..NULLIFIER_DEPTH {
        let bit = NULLIFIER_DEPTH - 1 - height;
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
            let value = reference_hash(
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
    (*nodes.get(&[0; 64]).unwrap_or(&empty[NULLIFIER_DEPTH]), path)
}

fn sequential_paths(keys: &[Digest64]) -> Vec<Vec<Digest64>> {
    assert!(keys.len() <= MAX_NULLIFIER_BATCH);
    keys.iter()
        .enumerate()
        .map(|(index, item)| reference_nullifiers(&CHAIN, &keys[..index], Some(*item)).1)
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

fn expect_error(
    storage: &mut LocalPublicStorage,
    commitments: &[Digest64],
    insertions: &[NullifierInsertion<'_>],
    expected: NullifierError,
) {
    let before = storage.snapshot();
    assert_eq!(
        storage.store_batch(commitments, insertions),
        Err(PublicStorageError::Nullifier(expected))
    );
    assert_eq!(storage.snapshot(), before);
}

#[test]
fn owned_empty_roots_match_independent_reference() {
    let storage = LocalPublicStorage::new(CHAIN);
    let snapshot = storage.snapshot();
    assert_eq!(snapshot.chain_id(), CHAIN);
    assert_eq!(snapshot.commitment_count(), 0);
    assert_eq!(snapshot.nullifier_count(), 0);
    assert_eq!(snapshot.commitment_root(), reference_commitments(&CHAIN, &[]));
    assert_eq!(snapshot.nullifier_root(), reference_nullifiers(&CHAIN, &[], None).0);
    let other = LocalPublicStorage::new([49; 32]).snapshot();
    assert_ne!(snapshot.commitment_root(), other.commitment_root());
    assert_ne!(snapshot.nullifier_root(), other.nullifier_root());
}

#[test]
fn sequential_batches_match_reference_roots_and_receipts() {
    let keys = [key(0), key(1), key(2), key(3), key(4), key(5), key(6), key(7)];
    let commitments: [Digest64; 8] = std::array::from_fn(|index| [index as u8 + 1; 64]);
    let paths = sequential_paths(&keys);
    let mut storage = LocalPublicStorage::new(CHAIN);
    let initial = storage.snapshot();
    let first = storage
        .store_batch(&commitments[..2], &entries(&keys[..3], &paths[..3]))
        .unwrap();
    assert_eq!(first.before(), initial);
    assert_eq!(first.after(), storage.snapshot());
    assert_eq!(first.first_commitment_index(), 0);
    assert_eq!(first.appended_commitments(), 2);
    assert_eq!(first.inserted_nullifiers(), 3);
    assert_eq!(first.after().commitment_count(), 2);
    assert_eq!(first.after().nullifier_count(), 3);
    assert_eq!(
        first.after().commitment_root(),
        reference_commitments(&CHAIN, &commitments[..2])
    );
    assert_eq!(
        first.after().nullifier_root(),
        reference_nullifiers(&CHAIN, &keys[..3], None).0
    );
    let second = storage
        .store_batch(&commitments[2..], &entries(&keys[3..], &paths[3..]))
        .unwrap();
    assert_eq!(second.before(), first.after());
    assert_eq!(second.after(), storage.snapshot());
    assert_eq!(second.first_commitment_index(), 2);
    assert_eq!(second.appended_commitments(), 6);
    assert_eq!(second.inserted_nullifiers(), 5);
    assert_eq!(second.after().commitment_count(), 8);
    assert_eq!(second.after().nullifier_count(), 8);
    assert_eq!(second.after().commitment_root(), reference_commitments(&CHAIN, &commitments));
    assert_eq!(second.after().nullifier_root(), reference_nullifiers(&CHAIN, &keys, None).0);
    assert_eq!(initial.commitment_count(), 0);
    assert_eq!(initial.nullifier_count(), 0);
    assert_eq!(first.after().commitment_count(), 2);
    assert_eq!(first.after().nullifier_count(), 3);
}

#[test]
fn maximum_batches_match_independent_reference_roots() {
    let keys: [Digest64; MAX_NULLIFIER_BATCH] = std::array::from_fn(|index| key(index as u8));
    let commitments = [[57; 64]; MAX_FRONTIER_BATCH];
    let paths = sequential_paths(&keys);
    let mut storage = LocalPublicStorage::new(CHAIN);
    storage.store_batch(&commitments, &entries(&keys, &paths)).unwrap();
    let snapshot = storage.snapshot();
    assert_eq!(snapshot.commitment_count(), 8);
    assert_eq!(snapshot.nullifier_count(), 8);
    assert_eq!(snapshot.commitment_root(), reference_commitments(&CHAIN, &commitments));
    assert_eq!(snapshot.nullifier_root(), reference_nullifiers(&CHAIN, &keys, None).0);
}

#[test]
fn duplicate_occupied_and_stale_paths_preserve_the_pair() {
    let keys = [key(0), key(1), key(2)];
    let paths = sequential_paths(&keys);
    let mut storage = LocalPublicStorage::new(CHAIN);
    storage.store_batch(&[[58; 64]], &entries(&keys[..1], &paths[..1])).unwrap();
    expect_error(
        &mut storage,
        &[[59; 64]],
        &[
            NullifierInsertion::new(keys[1], &paths[1]),
            NullifierInsertion::new(keys[1], &paths[1]),
        ],
        NullifierError::DuplicateNullifier,
    );
    let occupied = reference_nullifiers(&CHAIN, &keys[..1], Some(keys[0])).1;
    expect_error(
        &mut storage,
        &[[59; 64]],
        &[NullifierInsertion::new(keys[0], &occupied)],
        NullifierError::InvalidPath,
    );
    let stale = reference_nullifiers(&CHAIN, &[], Some(keys[1])).1;
    expect_error(
        &mut storage,
        &[[59; 64]],
        &[NullifierInsertion::new(keys[1], &stale)],
        NullifierError::InvalidPath,
    );
    storage.store_batch(&[[59; 64]], &entries(&keys[1..2], &paths[1..2])).unwrap();
    assert_eq!(storage.snapshot().commitment_count(), 2);
    assert_eq!(storage.snapshot().nullifier_count(), 2);
    assert_eq!(
        storage.snapshot().nullifier_root(),
        reference_nullifiers(&CHAIN, &keys[..2], None).0
    );
}

#[test]
fn nonsequential_second_path_does_not_publish_commitments() {
    let keys = [key(0), key(1)];
    let paths = sequential_paths(&keys);
    let stale_second = reference_nullifiers(&CHAIN, &[], Some(keys[1])).1;
    let mut storage = LocalPublicStorage::new(CHAIN);
    expect_error(
        &mut storage,
        &[[60; 64], [61; 64]],
        &[
            NullifierInsertion::new(keys[0], &paths[0]),
            NullifierInsertion::new(keys[1], &stale_second),
        ],
        NullifierError::InvalidPath,
    );
    let receipt = storage
        .store_batch(&[[60; 64], [61; 64]], &entries(&keys, &paths))
        .unwrap();
    assert_eq!(receipt.first_commitment_index(), 0);
    assert_eq!(receipt.after().commitment_count(), 2);
    assert_eq!(receipt.after().nullifier_count(), 2);
    assert_eq!(
        receipt.after().commitment_root(),
        reference_commitments(&CHAIN, &[[60; 64], [61; 64]])
    );
    assert_eq!(receipt.after().nullifier_root(), reference_nullifiers(&CHAIN, &keys, None).0);
}

#[test]
fn wrong_context_and_path_lengths_preserve_the_pair() {
    let item = key(0);
    let path = reference_nullifiers(&CHAIN, &[], Some(item)).1;
    let wrong_chain = reference_nullifiers(&[49; 32], &[], Some(item)).1;
    let mut long = path.clone();
    long.push([0; 64]);
    let mut storage = LocalPublicStorage::new(CHAIN);
    for invalid in [&wrong_chain[..], &path[..NULLIFIER_DEPTH - 1], &long[..]] {
        expect_error(
            &mut storage,
            &[[62; 64]],
            &[NullifierInsertion::new(item, invalid)],
            NullifierError::InvalidPath,
        );
    }
    storage
        .store_batch(&[[62; 64]], &[NullifierInsertion::new(item, &path)])
        .unwrap();
    assert_eq!(storage.snapshot().commitment_count(), 1);
    assert_eq!(storage.snapshot().nullifier_count(), 1);
}

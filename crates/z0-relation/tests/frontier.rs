use z0_relation::{
    merkle_leaf, merkle_parent, ChainId, CommitmentFrontier, Digest64, FrontierError, MerklePath,
    RelationError, FRONTIER_CAPACITY, FRONTIER_DEPTH, MAX_FRONTIER_BATCH,
};

fn commitments() -> [Digest64; 33] {
    let mut values = [[0; 64]; 33];
    for (index, value) in values.iter_mut().enumerate() {
        value[0] = (index + 1) as u8;
        value[1] = 0xa5;
        value[63] = (index * 7 + 3) as u8;
    }
    values
}

fn empty_hashes(chain: &ChainId) -> [Digest64; FRONTIER_DEPTH + 1] {
    let mut empty = [[0; 64]; FRONTIER_DEPTH + 1];
    empty[0] = merkle_leaf(chain, &[0; 64]);
    for height in 0..FRONTIER_DEPTH {
        empty[height + 1] = merkle_parent(chain, &empty[height], &empty[height]);
    }
    empty
}

// This dense tree uses pairwise levels, not count-bit carries or frontier slots.
// At most 64 leaves and 127 total digest nodes are retained.
fn dense_levels(chain: &ChainId, values: &[Digest64]) -> Vec<Vec<Digest64>> {
    assert!(values.len() <= 33);
    let width = values.len().max(1).next_power_of_two();
    let mut leaves = vec![merkle_leaf(chain, &[0; 64]); width];
    for (index, value) in values.iter().enumerate() {
        leaves[index] = merkle_leaf(chain, value);
    }
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let previous = levels.last().unwrap();
        let mut next = Vec::with_capacity(previous.len() / 2);
        for pair in previous.chunks_exact(2) {
            next.push(merkle_parent(chain, &pair[0], &pair[1]));
        }
        levels.push(next);
    }
    levels
}

fn dense_root(
    chain: &ChainId,
    levels: &[Vec<Digest64>],
    empty: &[Digest64; FRONTIER_DEPTH + 1],
) -> Digest64 {
    let depth = levels.len() - 1;
    let mut root = levels.last().unwrap()[0];
    for height in depth..FRONTIER_DEPTH {
        root = merkle_parent(chain, &root, &empty[height]);
    }
    root
}

fn dense_path(
    index: usize,
    levels: &[Vec<Digest64>],
    empty: &[Digest64; FRONTIER_DEPTH + 1],
) -> MerklePath {
    let depth = levels.len() - 1;
    let mut siblings = Vec::with_capacity(FRONTIER_DEPTH);
    let mut position = index;
    for level in &levels[..depth] {
        siblings.push(level[position ^ 1]);
        position >>= 1;
    }
    siblings.extend_from_slice(&empty[depth..FRONTIER_DEPTH]);
    MerklePath::new(index as u64, siblings).unwrap()
}

#[test]
fn every_small_prefix_and_membership_path_matches_dense_tree() {
    let chain = [0x41; 32];
    let values = commitments();
    let empty = empty_hashes(&chain);
    for count in 0..=values.len() {
        let mut frontier = CommitmentFrontier::new(chain);
        for batch in values[..count].chunks(MAX_FRONTIER_BATCH) {
            frontier.append_batch(batch).unwrap();
        }
        let levels = dense_levels(&chain, &values[..count]);
        let expected = dense_root(&chain, &levels, &empty);
        let snapshot = frontier.snapshot();
        assert_eq!(snapshot.chain_id(), chain);
        assert_eq!(snapshot.leaf_count(), count as u64);
        assert_eq!(snapshot.root(), expected);
        for index in 0..count {
            assert_eq!(
                dense_path(index, &levels, &empty).root(&chain, &values[index]),
                snapshot.root()
            );
        }
    }
}

#[test]
fn each_batch_size_and_every_split_agrees_with_sequential_appends() {
    let chain = [0x42; 32];
    let values = commitments();
    let empty = empty_hashes(&chain);
    for count in 1..=MAX_FRONTIER_BATCH {
        let mut frontier = CommitmentFrontier::new(chain);
        let before = frontier.snapshot();
        let receipt = frontier.append_batch(&values[..count]).unwrap();
        assert_eq!(receipt.first_index(), 0);
        assert_eq!(receipt.appended(), count as u8);
        assert_eq!(receipt.before(), before);
        assert_eq!(receipt.after(), frontier.snapshot());
        let levels = dense_levels(&chain, &values[..count]);
        assert_eq!(receipt.after().root(), dense_root(&chain, &levels, &empty));
    }

    let mut sequential = CommitmentFrontier::new(chain);
    for value in &values[..MAX_FRONTIER_BATCH] {
        sequential.append_batch(&[*value]).unwrap();
    }
    for split in 1..=MAX_FRONTIER_BATCH {
        let mut frontier = CommitmentFrontier::new(chain);
        let first = frontier.append_batch(&values[..split]).unwrap();
        assert_eq!(first.first_index(), 0);
        assert_eq!(first.after().leaf_count(), split as u64);
        if split < MAX_FRONTIER_BATCH {
            let second = frontier
                .append_batch(&values[split..MAX_FRONTIER_BATCH])
                .unwrap();
            assert_eq!(second.first_index(), split as u64);
            assert_eq!(second.appended(), (MAX_FRONTIER_BATCH - split) as u8);
            assert_eq!(second.before(), first.after());
        }
        assert_eq!(frontier.snapshot(), sequential.snapshot());
    }
}

#[test]
fn malformed_batch_sizes_preserve_the_observed_state() {
    let mut frontier = CommitmentFrontier::new([0x43; 32]);
    frontier.append_batch(&commitments()[..3]).unwrap();
    let before = frontier.snapshot();
    assert_eq!(
        frontier.append_batch(&[]),
        Err(FrontierError::InvalidBatchSize)
    );
    assert_eq!(frontier.snapshot(), before);
    assert_eq!(
        frontier.append_batch(&[[0x99; 64]; MAX_FRONTIER_BATCH + 1]),
        Err(FrontierError::InvalidBatchSize)
    );
    assert_eq!(frontier.snapshot(), before);
}

#[test]
fn padding_root_does_not_replace_the_owned_count() {
    let mut frontier = CommitmentFrontier::new([0x44; 32]);
    let before = frontier.snapshot();
    let receipt = frontier.append_batch(&[[0; 64]]).unwrap();
    assert_eq!(receipt.before(), before);
    assert_eq!(receipt.after().root(), before.root());
    assert_eq!(receipt.after().leaf_count(), 1);
    assert_ne!(receipt.after(), before);
    frontier.append_batch(&[[0; 64]; MAX_FRONTIER_BATCH]).unwrap();
    assert_eq!(frontier.snapshot().root(), before.root());
    assert_eq!(
        frontier.snapshot().leaf_count(),
        1 + MAX_FRONTIER_BATCH as u64
    );
}

#[test]
fn different_chains_keep_distinct_state_and_hash_contexts() {
    let values = commitments();
    let mut first = CommitmentFrontier::new([0x45; 32]);
    let mut second = CommitmentFrontier::new([0x46; 32]);
    first.append_batch(&values[..3]).unwrap();
    second.append_batch(&values[..3]).unwrap();
    assert_eq!(first.snapshot().chain_id(), [0x45; 32]);
    assert_eq!(second.snapshot().chain_id(), [0x46; 32]);
    assert_eq!(first.snapshot().leaf_count(), second.snapshot().leaf_count());
    assert_ne!(first.snapshot().root(), second.snapshot().root());
}

#[test]
fn occupied_paths_match_every_dense_prefix_snapshot() {
    let chain = [0x51; 32];
    let values = commitments();
    let empty = empty_hashes(&chain);
    for count in 1..=values.len() {
        let mut frontier = CommitmentFrontier::new(chain);
        for batch in values[..count].chunks(MAX_FRONTIER_BATCH) {
            frontier.append_batch(batch).unwrap();
        }
        let snapshot = frontier.snapshot();
        let levels = dense_levels(&chain, &values[..count]);
        assert_eq!(snapshot.root(), dense_root(&chain, &levels, &empty));
        for index in 0..count {
            assert_eq!(
                dense_path(index, &levels, &empty)
                    .check_frontier_membership(&snapshot, &values[index]),
                Ok(())
            );
        }
        if count < levels[0].len() {
            let padding = dense_path(count, &levels, &empty);
            assert_eq!(padding.root(&chain, &[0; 64]), snapshot.root());
            assert_eq!(
                padding.check_frontier_membership(&snapshot, &[0; 64]),
                Err(RelationError::InvalidPath)
            );
        }
    }
}

#[test]
fn padding_membership_requires_the_owned_occupied_count() {
    let chain = [0x52; 32];
    let empty = empty_hashes(&chain);
    let first = MerklePath::new(0, empty[..FRONTIER_DEPTH].to_vec()).unwrap();
    let second = MerklePath::new(1, empty[..FRONTIER_DEPTH].to_vec()).unwrap();
    let mut frontier = CommitmentFrontier::new(chain);
    let zero = frontier.snapshot();
    assert_eq!(first.root(&chain, &[0; 64]), zero.root());
    assert_eq!(
        first.check_frontier_membership(&zero, &[0; 64]),
        Err(RelationError::InvalidPath)
    );
    frontier.append_batch(&[[0; 64]]).unwrap();
    let one = frontier.snapshot();
    assert_eq!(one.root(), zero.root());
    assert_eq!(first.check_frontier_membership(&one, &[0; 64]), Ok(()));
    assert_eq!(second.root(&chain, &[0; 64]), one.root());
    assert_eq!(
        second.check_frontier_membership(&one, &[0; 64]),
        Err(RelationError::InvalidPath)
    );
    frontier.append_batch(&[[0; 64]]).unwrap();
    let two = frontier.snapshot();
    assert_eq!(two.root(), zero.root());
    assert_eq!(second.check_frontier_membership(&two, &[0; 64]), Ok(()));
}

#[test]
fn membership_refuses_wrong_context_commitment_and_path() {
    let chain = [0x53; 32];
    let values = commitments();
    let empty = empty_hashes(&chain);
    let levels = dense_levels(&chain, &values[..3]);
    let path = dense_path(0, &levels, &empty);
    let mut frontier = CommitmentFrontier::new(chain);
    frontier.append_batch(&values[..3]).unwrap();
    let snapshot = frontier.snapshot();
    assert_eq!(path.check_frontier_membership(&snapshot, &values[0]), Ok(()));

    let mut other_chain = CommitmentFrontier::new([0x54; 32]);
    other_chain.append_batch(&values[..3]).unwrap();
    assert_eq!(
        path.check_frontier_membership(&other_chain.snapshot(), &values[0]),
        Err(RelationError::InvalidPath)
    );
    let mut changed = values;
    changed[1][0] ^= 1;
    let mut other_root = CommitmentFrontier::new(chain);
    other_root.append_batch(&changed[..3]).unwrap();
    assert_eq!(other_root.snapshot().leaf_count(), snapshot.leaf_count());
    assert_eq!(
        path.check_frontier_membership(&other_root.snapshot(), &values[0]),
        Err(RelationError::InvalidPath)
    );
    assert_eq!(
        path.check_frontier_membership(&snapshot, &values[1]),
        Err(RelationError::InvalidPath)
    );
    let mut changed_levels = levels;
    changed_levels[0][1][0] ^= 1;
    assert_eq!(
        dense_path(0, &changed_levels, &empty)
            .check_frontier_membership(&snapshot, &values[0]),
        Err(RelationError::InvalidPath)
    );
}

#[test]
fn membership_requires_fixed_depth_and_bounded_index() {
    let chain = [0x55; 32];
    let value = [0x61; 64];
    let mut frontier = CommitmentFrontier::new(chain);
    frontier.append_batch(&[value]).unwrap();
    let snapshot = frontier.snapshot();
    for depth in [0, 1, FRONTIER_DEPTH - 1] {
        let path = MerklePath::new(0, vec![[0; 64]; depth]).unwrap();
        assert_eq!(
            path.check_frontier_membership(&snapshot, &value),
            Err(RelationError::InvalidPath)
        );
    }
    let last = MerklePath::new(FRONTIER_CAPACITY - 1, vec![[0; 64]; FRONTIER_DEPTH])
        .unwrap();
    assert_eq!(
        last.check_frontier_membership(&snapshot, &value),
        Err(RelationError::InvalidPath)
    );
    assert!(MerklePath::new(FRONTIER_CAPACITY, vec![[0; 64]; FRONTIER_DEPTH]).is_err());
    assert!(MerklePath::new(0, vec![[0; 64]; FRONTIER_DEPTH + 1]).is_err());
}

#[test]
fn snapshot_membership_does_not_assert_current_state() {
    let chain = [0x56; 32];
    let values = commitments();
    let empty = empty_hashes(&chain);
    let mut frontier = CommitmentFrontier::new(chain);
    frontier.append_batch(&values[..2]).unwrap();
    let past = frontier.snapshot();
    let old_path = dense_path(0, &dense_levels(&chain, &values[..2]), &empty);
    frontier.append_batch(&values[2..3]).unwrap();
    let current = frontier.snapshot();
    assert_ne!(past.root(), current.root());
    assert_eq!(old_path.check_frontier_membership(&past, &values[0]), Ok(()));
    assert_eq!(
        old_path.check_frontier_membership(&current, &values[0]),
        Err(RelationError::InvalidPath)
    );
    let new_path = dense_path(0, &dense_levels(&chain, &values[..3]), &empty);
    assert_eq!(new_path.check_frontier_membership(&current, &values[0]), Ok(()));
}

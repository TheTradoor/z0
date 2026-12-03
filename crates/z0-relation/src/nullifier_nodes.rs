//! Read-only public node preimages. The trusted root comes from the state owner.
//! Index records are sorted by the 64-byte digest and contain its two 64-byte
//! children. An empty subtree is implicit. Payloads are authenticated at the
//! original height and chain domain before a child can influence a path.
use super::{empty_leaf, occupied_leaf, parent, path_is_right, ChainId, Digest64,
    MAX_NULLIFIER_BATCH, NULLIFIER_DEPTH};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

const RECORD_BYTES: u64 = 192;

#[derive(Debug)]
pub enum NullifierNodeReadError {
    Io(io::Error),
    InvalidFile,
    InvalidBatch,
    MissingNode,
    InvalidNode,
    AlreadyOccupied,
    Allocation,
}

impl From<io::Error> for NullifierNodeReadError {
    fn from(error: io::Error) -> Self { Self::Io(error) }
}

/// A mounted public search index supplies candidate preimages only. Each
/// lookup executes at most 64 binary-search steps even for hostile file sizes.
pub struct NullifierNodeFile {
    index: NodeIndex<File>,
}

struct NodeIndex<R> {
    file: R,
    records: u64,
}

impl NullifierNodeFile {
    pub fn open(file: File) -> Result<Self, NullifierNodeReadError> {
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() % RECORD_BYTES != 0 {
            return Err(NullifierNodeReadError::InvalidFile);
        }
        Ok(Self { index: NodeIndex { file, records: metadata.len() / RECORD_BYTES } })
    }

    pub(crate) fn paths(&mut self, chain: &ChainId, root: Digest64, keys: &[Digest64])
        -> Result<Vec<Vec<Digest64>>, NullifierNodeReadError>
    {
        self.index.paths(chain, root, keys)
    }
}

impl<R: Read + Seek> NodeIndex<R> {
    fn children(&mut self, chain: &ChainId, height: usize, wanted: &Digest64)
        -> Result<(Digest64, Digest64), NullifierNodeReadError>
    {
        let mut low = 0;
        let mut high = self.records;
        while low < high {
            let mid = low + (high - low) / 2;
            self.file.seek(SeekFrom::Start(mid * RECORD_BYTES))?;
            let mut key = [0u8; 64];
            self.file.read_exact(&mut key)?;
            match key.cmp(wanted) {
                std::cmp::Ordering::Less => low = mid + 1,
                std::cmp::Ordering::Greater => high = mid,
                std::cmp::Ordering::Equal => {
                    let mut left = [0u8; 64];
                    let mut right = [0u8; 64];
                    self.file.read_exact(&mut left)?;
                    self.file.read_exact(&mut right)?;
                    if parent(chain, height, &left, &right) != *wanted {
                        return Err(NullifierNodeReadError::InvalidNode);
                    }
                    return Ok((left, right));
                }
            }
        }
        Err(NullifierNodeReadError::MissingNode)
    }

    /// Build the successive paths `insert_batch` consumes. Read only.
    pub(crate) fn paths(&mut self, chain: &ChainId, root: Digest64, keys: &[Digest64])
        -> Result<Vec<Vec<Digest64>>, NullifierNodeReadError>
    {
        if keys.is_empty() || keys.len() > MAX_NULLIFIER_BATCH
            || keys.iter().enumerate().any(|(i, key)| keys[..i].contains(key))
        {
            return Err(NullifierNodeReadError::InvalidBatch);
        }
        let mut empty = Vec::new();
        empty.try_reserve_exact(NULLIFIER_DEPTH + 1).map_err(|_| NullifierNodeReadError::Allocation)?;
        if empty.capacity() != NULLIFIER_DEPTH + 1 { return Err(NullifierNodeReadError::Allocation); }
        empty.push(empty_leaf(chain));
        for height in 0..NULLIFIER_DEPTH {
            let child = &empty[height];
            let next = parent(chain, height, child, child);
            empty.push(next);
        }
        let mut paths: Vec<Vec<Digest64>> = Vec::new();
        paths.try_reserve_exact(keys.len()).map_err(|_| NullifierNodeReadError::Allocation)?;
        if paths.capacity() != keys.len() { return Err(NullifierNodeReadError::Allocation); }
        for (index, key) in keys.iter().enumerate() {
            let mut path = Vec::new();
            path.try_reserve_exact(NULLIFIER_DEPTH).map_err(|_| NullifierNodeReadError::Allocation)?;
            if path.capacity() != NULLIFIER_DEPTH { return Err(NullifierNodeReadError::Allocation); }
            path.resize(NULLIFIER_DEPTH, [0; 64]);
            let mut node = root;
            for height in (0..NULLIFIER_DEPTH).rev() {
                let (left, right) = if node == empty[height + 1] {
                    (empty[height], empty[height])
                } else {
                    self.children(chain, height, &node)?
                };
                let (child, sibling) = if path_is_right(key, height) { (right, left) } else { (left, right) };
                node = child;
                path[height] = sibling;
            }
            if node != empty[0] { return Err(NullifierNodeReadError::AlreadyOccupied); }

            // Prior insertions change exactly one sibling of this key, at
            // their first divergent bit from the root. Fold each prior leaf in
            // insertion order, using *its* already updated proof below that bit.
            for (prior_key, prior_path) in keys[..index].iter().zip(&paths) {
                let fork = (0..NULLIFIER_DEPTH).rev()
                    .find(|&h| path_is_right(key, h) != path_is_right(prior_key, h))
                    .ok_or(NullifierNodeReadError::InvalidBatch)?;
                let mut occupied = occupied_leaf(chain, prior_key);
                for (h, sibling) in prior_path[..fork].iter().enumerate() {
                    occupied = if path_is_right(prior_key, h) {
                        parent(chain, h, sibling, &occupied)
                    } else {
                        parent(chain, h, &occupied, sibling)
                    };
                }
                path[fork] = occupied;
            }
            paths.push(path);
        }
        Ok(paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{NullifierAccumulator, NullifierInsertion};
    use std::collections::BTreeMap;
    use std::io::Cursor;

    fn key(high: u8, low: u8) -> Digest64 {
        let mut key = [0; 64];
        key[0] = high;
        key[63] = low;
        key
    }

    fn index_one(chain: &ChainId, key: Digest64) -> (Digest64, NodeIndex<Cursor<Vec<u8>>>) {
        let mut records = BTreeMap::new();
        let mut occupied = occupied_leaf(chain, &key);
        let mut empty = empty_leaf(chain);
        for height in 0..NULLIFIER_DEPTH {
            let (left, right) = if path_is_right(&key, height) { (empty, occupied) } else { (occupied, empty) };
            occupied = parent(chain, height, &left, &right);
            assert!(records.insert(occupied, (left, right)).is_none());
            empty = parent(chain, height, &empty, &empty);
        }
        let mut bytes = Vec::new();
        for (digest, (left, right)) in records {
            bytes.extend_from_slice(&digest);
            bytes.extend_from_slice(&left);
            bytes.extend_from_slice(&right);
        }
        (occupied, NodeIndex { file: Cursor::new(bytes), records: NULLIFIER_DEPTH as u64 })
    }

    #[test]
    fn authenticated_index_and_sequential_updates_feed_original_accumulator() {
        let chain = [35; 32];
        let first = key(0x80, 3);
        let mut owner = NullifierAccumulator::new(chain);
        let mut empty = NodeIndex { file: Cursor::new(Vec::new()), records: 0 };
        let path = empty.paths(&chain, owner.snapshot().root(), &[first]).unwrap();
        let root = owner.insert_batch(&[NullifierInsertion::new(first, &path[0])]).unwrap().root();
        let (indexed, mut disk) = index_one(&chain, first);
        assert_eq!(root, indexed);
        let keys = [key(0x80, 7), key(0, 4), key(0x80, 5), key(0, 3), key(0x80, 6)];
        let paths = disk.paths(&chain, root, &keys).unwrap();
        let refs: Vec<_> = keys.iter().zip(&paths).map(|(key, path)| NullifierInsertion::new(*key, path)).collect();
        assert_eq!(owner.insert_batch(&refs).unwrap().count(), 1 + keys.len() as u64);
        assert!(matches!(disk.paths(&chain, root, &[first]), Err(NullifierNodeReadError::AlreadyOccupied)));
        assert!(matches!(disk.paths(&chain, root, &[keys[0], keys[0]]), Err(NullifierNodeReadError::InvalidBatch)));
        assert!(matches!(empty.paths(&chain, root, &keys), Err(NullifierNodeReadError::MissingNode)));
        // The legitimate root key remains present; corrupt its child preimage.
        for chunk in disk.file.get_mut().chunks_exact_mut(RECORD_BYTES as usize) {
            if chunk[..64] == root { chunk[64] ^= 1; }
        }
        assert!(matches!(disk.paths(&chain, root, &keys), Err(NullifierNodeReadError::InvalidNode)));
    }
}

//! Witness paths in the ledger's two trees, for wallets building a payment witness.
//!
//! The ledger itself keeps only frontiers (`CommitmentFrontier`, `OriginFrontier`): enough to
//! extend the trees and know their roots, not to prove a leaf. A node that also keeps the leaves
//! in order (it has every block body) can rebuild any path with these functions. They use
//! exactly the conventions of `z0-relation` (note tree: `merkle_leaf` / `merkle_parent`,
//! empty leaf = leaf hash of a zero commitment; origin tree: framed SHA3-512 with the origin
//! node/empty domains, level-tagged parents), checked against the frontiers' roots in the tests
//! below and, by callers, against the root the ledger recorded for the snapshot.
//!
//! Cost: `note_path` and `origin_path` rebuild every level, O(n) hashes for n leaves; they are
//! the reference. A node serving wallets keeps a [`NoteTree`] and an [`OriginTree`] instead:
//! the same paths for O(depth) hashes each, from about one stored node per 16 leaves.

use std::io;
use std::path::{Path, PathBuf};

use sha3::{Digest, Sha3_512};

use crate::archive::Column;
use z0_relation::{merkle_leaf, merkle_parent, ChainId, Digest64, FRONTIER_DEPTH, ORIGIN_BINDING_VERSION, ORIGIN_DEPTH};

/// Siblings from the leaf level up, and the root, of leaf `index` in the depth-`DEPTH` tree whose
/// first `leaves.len()` leaves are `leaves` (already leaf-hashed) and whose other leaves are
/// `empty[0]`. `empty[l]` is the root of an empty subtree of height `l`.
fn path<const DEPTH: usize>(
    leaves: &[Digest64],
    index: usize,
    empty: &[Digest64; DEPTH],
    empty_top: Digest64,
    parent: impl Fn(usize, &Digest64, &Digest64) -> Digest64,
) -> Option<(Digest64, Vec<Digest64>)> {
    if index >= leaves.len() || (leaves.len() as u128) > (1u128 << DEPTH) {
        return None;
    }
    let mut layer: Vec<Digest64> = leaves.to_vec();
    let mut siblings = Vec::with_capacity(DEPTH);
    let mut i = index;
    for (level, e) in empty.iter().enumerate() {
        siblings.push(*layer.get(i ^ 1).unwrap_or(e));
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for k in 0..layer.len().div_ceil(2) {
            next.push(parent(level, &layer[2 * k], layer.get(2 * k + 1).unwrap_or(e)));
        }
        layer = next;
        i >>= 1;
    }
    let root = layer.first().copied().unwrap_or(empty_top);
    Some((root, siblings))
}

/// Roots of the empty note subtrees of heights `0..FRONTIER_DEPTH`, and of the empty tree.
fn note_empty(chain: &ChainId) -> ([Digest64; FRONTIER_DEPTH], Digest64) {
    let mut empty = [[0u8; 64]; FRONTIER_DEPTH];
    empty[0] = merkle_leaf(chain, &[0; 64]);
    for l in 1..FRONTIER_DEPTH {
        empty[l] = merkle_parent(chain, &empty[l - 1], &empty[l - 1]);
    }
    let top = merkle_parent(chain, &empty[FRONTIER_DEPTH - 1], &empty[FRONTIER_DEPTH - 1]);
    (empty, top)
}

/// Membership path of the note commitment at `index` in the note tree holding `commitments`
/// (in ledger order). Returns (root, 32 siblings); `None` if `index` is out of range.
pub fn note_path(chain: &ChainId, commitments: &[Digest64], index: usize) -> Option<(Digest64, Vec<Digest64>)> {
    let (empty, top) = note_empty(chain);
    let leaves: Vec<Digest64> = commitments.iter().map(|c| merkle_leaf(chain, c)).collect();
    path::<FRONTIER_DEPTH>(&leaves, index, &empty, top, |_, l, r| merkle_parent(chain, l, r))
}

fn framed(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut h = Sha3_512::new();
    for f in std::iter::once(domain).chain(fields.iter().copied()) {
        h.update((f.len() as u32).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

fn origin_parent(chain: &ChainId, level: usize, l: &Digest64, r: &Digest64) -> Digest64 {
    framed(
        b"z0.relation.origin-node.v1",
        &[&ORIGIN_BINDING_VERSION.to_be_bytes(), chain, &(level as u16).to_be_bytes(), l, r],
    )
}

/// Roots of the empty origin subtrees of heights `0..ORIGIN_DEPTH`, and of the empty tree.
fn origin_empty(chain: &ChainId) -> ([Digest64; ORIGIN_DEPTH], Digest64) {
    let mut empty = [[0u8; 64]; ORIGIN_DEPTH];
    empty[0] = framed(b"z0.relation.origin-empty.v1", &[&ORIGIN_BINDING_VERSION.to_be_bytes(), chain]);
    for l in 1..ORIGIN_DEPTH {
        empty[l] = origin_parent(chain, l - 1, &empty[l - 1], &empty[l - 1]);
    }
    let top = origin_parent(chain, ORIGIN_DEPTH - 1, &empty[ORIGIN_DEPTH - 1], &empty[ORIGIN_DEPTH - 1]);
    (empty, top)
}

/// Inclusion path of the origin record at `index` in the origin tree whose leaves are
/// `record_commitments` (`OriginRecord::commitment()`, in ledger order). Returns
/// (root, 32 siblings); `None` if `index` is out of range.
pub fn origin_path(chain: &ChainId, record_commitments: &[Digest64], index: usize) -> Option<(Digest64, Vec<Digest64>)> {
    let (empty, top) = origin_empty(chain);
    path::<ORIGIN_DEPTH>(record_commitments, index, &empty, top, |level, l, r| origin_parent(chain, level, l, r))
}

/// Heights of interior nodes that are not stored but hashed again from the leaves when a path
/// needs them: 16 times less memory for at most 2^(SKIP+2) more hashes per path.
const SKIP: usize = 4;

/// One stored level: in memory, or a column on disk.
enum Level {
    Mem(Vec<Digest64>),
    Disk(Column),
}

impl Level {
    fn get(&self, k: u64) -> io::Result<Digest64> {
        match self {
            Level::Mem(v) => v.get(k as usize).copied().ok_or_else(|| io::Error::other("tree node out of range")),
            Level::Disk(c) => c.get(k)?.try_into().map_err(|_| io::Error::other("tree node of the wrong size")),
        }
    }

    fn push(&mut self, node: Digest64) -> io::Result<()> {
        match self {
            Level::Mem(v) => v.push(node),
            Level::Disk(c) => {
                c.push(&node)?;
            }
        }
        Ok(())
    }

    fn truncate(&mut self, n: u64) -> io::Result<()> {
        match self {
            Level::Mem(v) => v.truncate(n as usize),
            Level::Disk(c) => c.truncate(n)?,
        }
        Ok(())
    }
}

/// Interior nodes of an append-only tree whose leaves the caller keeps.
///
/// `levels[h - SKIP - 1][k]` is the node of height `h > SKIP` over leaves `k << h .. (k + 1) << h`,
/// stored once all of them exist, so that level holds `len >> h` nodes. Such a node does not
/// change while its leaves stay: the same store serves a path in every prefix of the tree.
#[derive(Default)]
struct Levels {
    len: usize,
    levels: Vec<Level>,
    /// Directory, file name and check tag of levels kept on disk.
    disk: Option<(PathBuf, &'static str, &'static [u8])>,
}

impl Levels {
    fn level_path(dir: &Path, name: &str, i: usize) -> PathBuf {
        dir.join(format!("{name}-{i}.col"))
    }

    /// Levels on disk in `dir`, holding the nodes of the first `len` leaves. Files from a longer
    /// tree are cut back; a file shorter than `len` needs is an error.
    fn on_disk(dir: &Path, name: &'static str, tag: &'static [u8], len: usize) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut levels = Vec::new();
        for i in 0..64 {
            let path = Self::level_path(dir, name, i);
            let want = (len as u64).checked_shr((i + SKIP + 1) as u32).unwrap_or(0);
            if want == 0 {
                if path.exists() {
                    std::fs::remove_file(&path)?;
                }
                continue;
            }
            let mut c = Column::open(&path, tag, 64)?;
            if c.len() < want {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "tree level shorter than its leaves"));
            }
            c.truncate(want)?;
            levels.push(Level::Disk(c));
        }
        Ok(Self { len, levels, disk: Some((dir.to_path_buf(), name, tag)) })
    }

    fn new_level(&self) -> io::Result<Level> {
        match &self.disk {
            None => Ok(Level::Mem(Vec::new())),
            Some((dir, name, tag)) => {
                let mut c = Column::open(&Self::level_path(dir, name, self.levels.len()), tag, 64)?;
                c.truncate(0)?;
                Ok(Level::Disk(c))
            }
        }
    }

    /// Take in leaves `self.len..len`; `leaf(i)` is the leaf hash at `i < len`.
    fn extend(&mut self, len: usize, leaf: impl Fn(usize) -> Digest64, parent: impl Fn(usize, &Digest64, &Digest64) -> Digest64) -> io::Result<()> {
        let low = SKIP + 1;
        for k in (self.len >> low)..(len >> low) {
            let (l, r) = (self.node(SKIP, 2 * k as u64, &leaf, &parent)?, self.node(SKIP, 2 * k as u64 + 1, &leaf, &parent)?);
            let mut node = parent(SKIP, &l, &r);
            let (mut k, mut h) = (k, low);
            loop {
                if self.levels.len() < h - SKIP {
                    let level = self.new_level()?;
                    self.levels.push(level);
                }
                self.levels[h - low].push(node)?;
                if k & 1 == 0 {
                    break;
                }
                node = parent(h, &self.levels[h - low].get(k as u64 - 1)?, &node);
                k >>= 1;
                h += 1;
            }
        }
        self.len = self.len.max(len);
        Ok(())
    }

    /// The complete node of height `h` over leaves `k << h ..`: stored above `SKIP`, hashed
    /// from the leaves at or below it.
    fn node(&self, h: usize, k: u64, leaf: &impl Fn(usize) -> Digest64, parent: &impl Fn(usize, &Digest64, &Digest64) -> Digest64) -> io::Result<Digest64> {
        Ok(match h {
            0 => leaf(k as usize),
            h if h > SKIP => self.levels[h - SKIP - 1].get(k)?,
            h => parent(h - 1, &self.node(h - 1, 2 * k, leaf, parent)?, &self.node(h - 1, 2 * k + 1, leaf, parent)?),
        })
    }

    fn heap_bytes(&self) -> usize {
        self.levels
            .iter()
            .map(|l| match l {
                Level::Mem(v) => v.capacity() * size_of::<Digest64>(),
                Level::Disk(c) => c.cache_bytes(),
            })
            .sum()
    }

    /// Forget the leaves from `len` on.
    fn truncate(&mut self, len: usize) -> io::Result<()> {
        if len < self.len {
            for (i, level) in self.levels.iter_mut().enumerate() {
                level.truncate(len.checked_shr((i + SKIP + 1) as u32).unwrap_or(0) as u64)?;
            }
            self.len = len;
        }
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        for l in &self.levels {
            if let Level::Disk(c) = l {
                c.sync()?;
            }
        }
        Ok(())
    }

    /// As [`path`] for the tree of the first `count` leaves: at most `DEPTH + 2^(SKIP+2)` calls
    /// of `parent` and `2^(SKIP+2)` of `leaf`.
    fn path<const DEPTH: usize>(
        &self,
        count: usize,
        index: usize,
        empty: &[Digest64; DEPTH],
        leaf: impl Fn(usize) -> Digest64,
        parent: impl Fn(usize, &Digest64, &Digest64) -> Digest64,
    ) -> Option<(Digest64, Vec<Digest64>)> {
        if index >= count || count > self.len || (count as u128) >= (1u128 << DEPTH) {
            return None;
        }
        let (count, index) = (count as u64, index as u64);
        // The node of the current height above leaf `count`, when some but not all of its
        // leaves are below `count`: the only node of that height that is not complete.
        let mut edge: Option<Digest64> = None;
        let mut siblings = Vec::with_capacity(DEPTH);
        for (h, e) in empty.iter().enumerate() {
            let node = |k: u64| match k.cmp(&(count >> h)) {
                std::cmp::Ordering::Less => self.node(h, k, &leaf, &parent).ok(),
                std::cmp::Ordering::Equal => Some(edge.unwrap_or(*e)),
                std::cmp::Ordering::Greater => Some(*e),
            };
            siblings.push(node((index >> h) ^ 1)?);
            let k = count >> (h + 1);
            let partial = count & ((1u64 << (h + 1)) - 1) != 0;
            edge = if partial { Some(parent(h, &node(2 * k)?, &node(2 * k + 1)?)) } else { None };
        }
        Some((edge?, siblings))
    }
}

/// The note tree's interior nodes, kept in step with the commitments of the best chain.
/// `commitment(i)` is the note commitment at leaf `i`.
pub struct NoteTree {
    chain: ChainId,
    empty: [Digest64; FRONTIER_DEPTH],
    levels: Levels,
}

impl NoteTree {
    pub fn heap_bytes(&self) -> usize {
        self.levels.heap_bytes()
    }

    pub fn new(chain: ChainId) -> Self {
        Self { chain, empty: note_empty(&chain).0, levels: Levels::default() }
    }

    /// The nodes kept in files of `dir`, for the first `len` leaves (see `Levels::on_disk`).
    pub fn on_disk(chain: ChainId, dir: &Path, len: usize) -> io::Result<Self> {
        Ok(Self { chain, empty: note_empty(&chain).0, levels: Levels::on_disk(dir, "note", b"z0.witness.note.v1", len)? })
    }

    pub fn sync(&self) -> io::Result<()> {
        self.levels.sync()
    }

    pub fn len(&self) -> usize {
        self.levels.len
    }

    pub fn is_empty(&self) -> bool {
        self.levels.len == 0
    }

    /// Take in the leaves up to `len` (appended after the ones already held).
    pub fn extend(&mut self, len: usize, commitment: impl Fn(usize) -> Digest64) -> io::Result<()> {
        let chain = self.chain;
        self.levels.extend(len, |i| merkle_leaf(&chain, &commitment(i)), |_, l, r| merkle_parent(&chain, l, r))
    }

    /// Forget the leaves from `len` on (their blocks left the best chain).
    pub fn truncate(&mut self, len: usize) -> io::Result<()> {
        self.levels.truncate(len)
    }

    /// As [`note_path`] over the first `count` leaves, for O(depth) hashes.
    pub fn path(&self, count: usize, index: usize, commitment: impl Fn(usize) -> Digest64) -> Option<(Digest64, Vec<Digest64>)> {
        let chain = &self.chain;
        self.levels.path(count, index, &self.empty, |i| merkle_leaf(chain, &commitment(i)), |_, l, r| merkle_parent(chain, l, r))
    }
}

/// The origin tree's interior nodes, kept in step with the origin records of the best chain.
/// `record(i)` is `OriginRecord::commitment()` of leaf `i`.
pub struct OriginTree {
    chain: ChainId,
    empty: [Digest64; ORIGIN_DEPTH],
    levels: Levels,
}

impl OriginTree {
    pub fn heap_bytes(&self) -> usize {
        self.levels.heap_bytes()
    }

    pub fn new(chain: ChainId) -> Self {
        Self { chain, empty: origin_empty(&chain).0, levels: Levels::default() }
    }

    pub fn on_disk(chain: ChainId, dir: &Path, len: usize) -> io::Result<Self> {
        Ok(Self { chain, empty: origin_empty(&chain).0, levels: Levels::on_disk(dir, "origin", b"z0.witness.origin.v1", len)? })
    }

    pub fn sync(&self) -> io::Result<()> {
        self.levels.sync()
    }

    pub fn len(&self) -> usize {
        self.levels.len
    }

    pub fn is_empty(&self) -> bool {
        self.levels.len == 0
    }

    /// Take in the leaves up to `len` (appended after the ones already held).
    pub fn extend(&mut self, len: usize, record: impl Fn(usize) -> Digest64) -> io::Result<()> {
        let chain = self.chain;
        self.levels.extend(len, record, |level, l, r| origin_parent(&chain, level, l, r))
    }

    /// Forget the leaves from `len` on (their blocks left the best chain).
    pub fn truncate(&mut self, len: usize) -> io::Result<()> {
        self.levels.truncate(len)
    }

    /// As [`origin_path`] over the first `count` leaves, for O(depth) hashes.
    pub fn path(&self, count: usize, index: usize, record: impl Fn(usize) -> Digest64) -> Option<(Digest64, Vec<Digest64>)> {
        let chain = &self.chain;
        self.levels.path(count, index, &self.empty, record, |level, l, r| origin_parent(chain, level, l, r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_relation::{CommitmentFrontier, MerklePath, OriginFrontier, OriginKindClaim, OriginRecord};

    const CHAIN: ChainId = [7; 32];

    fn commitment(i: u64) -> Digest64 {
        let mut c = [0x33; 64];
        c[..8].copy_from_slice(&i.to_be_bytes());
        c
    }

    #[test]
    fn note_paths_match_the_frontier_root() {
        let mut frontier = CommitmentFrontier::new(CHAIN);
        let mut all = Vec::new();
        for n in [1usize, 2, 3, 5, 8, 13] {
            while all.len() < n {
                let c = commitment(all.len() as u64);
                frontier.append_batch(&[c]).unwrap();
                all.push(c);
            }
            for i in 0..n {
                let (root, siblings) = note_path(&CHAIN, &all, i).unwrap();
                assert_eq!(root, frontier.snapshot().root(), "n={n} i={i}");
                assert_eq!(siblings.len(), FRONTIER_DEPTH);
                let p = MerklePath::new(i as u64, siblings).unwrap();
                assert_eq!(p.root(&CHAIN, &all[i]), root);
                p.check_frontier_membership(&frontier.snapshot(), &all[i]).unwrap();
            }
            assert!(note_path(&CHAIN, &all, n).is_none());
        }
    }

    #[test]
    fn origin_paths_match_the_frontier_root() {
        let mut frontier = OriginFrontier::new(CHAIN);
        let mut records = Vec::new();
        for i in 0..11u64 {
            let kind = if i % 3 == 0 { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
            let r = OriginRecord::new(CHAIN, commitment(i), 2, 1, [9; 32], i + 1, kind);
            frontier.append_batch(&[OriginRecord::new(CHAIN, commitment(i), 2, 1, [9; 32], i + 1, kind)]).unwrap();
            records.push(r.commitment());
            let snapshot = frontier.snapshot();
            for j in 0..records.len() {
                let (root, siblings) = origin_path(&CHAIN, &records, j).unwrap();
                assert_eq!(root, snapshot.root(), "n={} j={j}", records.len());
                let kind_j = if j % 3 == 0 { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
                let rec = OriginRecord::new(CHAIN, commitment(j as u64), 2, 1, [9; 32], j as u64 + 1, kind_j);
                rec.check_inclusion(&snapshot, j as u64, &siblings).unwrap();
            }
        }
        // Empty tree root (no leaves): nothing to prove.
        assert!(origin_path(&CHAIN, &[], 0).is_none());
    }

    /// xorshift64: test sizes and indices, reproducible.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn sizes() -> Vec<usize> {
        let mut sizes: Vec<usize> = (1..=40).collect();
        for p in 6..=11 {
            sizes.extend([(1 << p) - 1, 1 << p, (1 << p) + 1]);
        }
        let mut s = 0x7A30_5EED_u64;
        sizes.extend((0..60).map(|_| 1 + (next(&mut s) % 3000) as usize));
        sizes
    }

    fn indices(n: usize, s: &mut u64) -> Vec<usize> {
        let mut v = vec![0, n - 1, n / 2];
        v.extend((0..5).map(|_| (next(s) % n as u64) as usize));
        v
    }

    fn record(i: u64) -> Digest64 {
        OriginRecord::new(CHAIN, commitment(i), 2, 1, [9; 32], i + 1, OriginKindClaim::Ordinary).commitment()
    }

    #[test]
    fn cached_paths_equal_the_rebuilt_ones() {
        let max = *sizes().iter().max().unwrap();
        let notes: Vec<Digest64> = (0..max as u64).map(commitment).collect();
        let records: Vec<Digest64> = (0..max as u64).map(record).collect();
        let mut note_tree = NoteTree::new(CHAIN);
        let mut origin_tree = OriginTree::new(CHAIN);
        // Grown in uneven steps, as blocks append.
        let mut s = 0xB10C_u64;
        while note_tree.len() < max {
            let to = (note_tree.len() + 1 + (next(&mut s) % 37) as usize).min(max);
            note_tree.extend(to, |i| notes[i]).unwrap();
            origin_tree.extend(to, |i| records[i]).unwrap();
        }
        // Every prefix of the tree is served from the one store.
        for n in sizes() {
            for i in indices(n, &mut s) {
                assert_eq!(note_tree.path(n, i, |k| notes[k]), note_path(&CHAIN, &notes[..n], i), "note n={n} i={i}");
                assert_eq!(origin_tree.path(n, i, |k| records[k]), origin_path(&CHAIN, &records[..n], i), "origin n={n} i={i}");
            }
            assert!(note_tree.path(n, n, |k| notes[k]).is_none());
            assert!(origin_tree.path(n, n, |k| records[k]).is_none());
        }
        assert!(note_tree.path(max + 1, 0, |k| notes[k]).is_none(), "more leaves than the store holds");
        assert!(note_tree.path(0, 0, |k| notes[k]).is_none());
    }

    #[test]
    fn cached_paths_follow_a_reorg() {
        let mut s = 0x2E02_u64;
        for round in 0..40 {
            let before = 1 + (next(&mut s) % 700) as usize;
            let keep = (next(&mut s) % (before as u64 + 1)) as usize;
            // Around powers of two as well: a rollback across a completed subtree.
            let keep = if round % 4 == 0 { before.next_power_of_two() / 2 } else { keep };
            let after = keep + 1 + (next(&mut s) % 700) as usize;
            let mut notes: Vec<Digest64> = (0..before as u64).map(commitment).collect();
            let mut records: Vec<Digest64> = (0..before as u64).map(record).collect();
            let mut note_tree = NoteTree::new(CHAIN);
            let mut origin_tree = OriginTree::new(CHAIN);
            note_tree.extend(before, |i| notes[i]).unwrap();
            origin_tree.extend(before, |i| records[i]).unwrap();
            // The other branch: different leaves from `keep` on.
            notes.truncate(keep);
            records.truncate(keep);
            notes.extend((keep as u64..after as u64).map(|i| commitment(i + (1 << 40))));
            records.extend((keep as u64..after as u64).map(|i| record(i + (1 << 40))));
            note_tree.truncate(keep).unwrap();
            origin_tree.truncate(keep).unwrap();
            assert_eq!((note_tree.len(), origin_tree.len()), (keep, keep));
            note_tree.extend(after, |i| notes[i]).unwrap();
            origin_tree.extend(after, |i| records[i]).unwrap();
            for n in [after, keep.max(1), keep + 1, 1 + (next(&mut s) % after as u64) as usize] {
                for i in indices(n, &mut s) {
                    assert_eq!(note_tree.path(n, i, |k| notes[k]), note_path(&CHAIN, &notes[..n], i), "note {before}->{keep}->{after} n={n} i={i}");
                    assert_eq!(origin_tree.path(n, i, |k| records[k]), origin_path(&CHAIN, &records[..n], i), "origin {before}->{keep}->{after} n={n} i={i}");
                }
            }
        }
    }

    #[test]
    fn levels_on_disk_serve_the_same_paths_and_reopen() {
        let dir = std::env::temp_dir().join(format!("z0-paths-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let n = 3000usize;
        let notes: Vec<Digest64> = (0..n as u64).map(commitment).collect();
        let mut mem = NoteTree::new(CHAIN);
        let mut disk = NoteTree::on_disk(CHAIN, &dir, 0).unwrap();
        mem.extend(n, |i| notes[i]).unwrap();
        disk.extend(2000, |i| notes[i]).unwrap();
        disk.extend(n, |i| notes[i]).unwrap();
        disk.sync().unwrap();
        let mut s = 0xD15C_u64;
        for count in [1usize, 33, 1024, 2999, 3000] {
            for i in indices(count, &mut s) {
                assert_eq!(disk.path(count, i, |k| notes[k]), mem.path(count, i, |k| notes[k]));
            }
        }
        drop(disk);
        // reopened for a shorter tree: the nodes above it are cut, the rest serve as before
        let mut disk = NoteTree::on_disk(CHAIN, &dir, 1500).unwrap();
        assert_eq!(disk.path(1500, 700, |k| notes[k]), note_path(&CHAIN, &notes[..1500], 700));
        disk.extend(n, |i| notes[i]).unwrap();
        assert_eq!(disk.path(n, 2500, |k| notes[k]), mem.path(n, 2500, |k| notes[k]));
        drop(disk);
        assert!(NoteTree::on_disk(CHAIN, &dir, 1 << 20).is_err(), "more leaves than the files hold");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cached_path_costs_at_most_depth_hashes() {
        use std::cell::Cell;
        let n = 5000usize;
        let leaves: Vec<Digest64> = (0..n as u64).map(|i| merkle_leaf(&CHAIN, &commitment(i))).collect();
        let (empty, top) = note_empty(&CHAIN);
        let mut levels = Levels::default();
        levels.extend(n, |i| leaves[i], |_, l, r| merkle_parent(&CHAIN, l, r)).unwrap();
        assert!(levels.heap_bytes() <= 2 * (n >> SKIP) * size_of::<Digest64>(), "about one stored node per 2^SKIP leaves");
        let mut s = 0xC057_u64;
        for count in [1usize, 2, 3, 1023, 1024, 1025, 4095, 4096, 4097, 4999, 5000] {
            for index in indices(count, &mut s) {
                let (parents, reads) = (Cell::new(0usize), Cell::new(0usize));
                let cached = levels.path::<FRONTIER_DEPTH>(
                    count,
                    index,
                    &empty,
                    |i| {
                        reads.set(reads.get() + 1);
                        leaves[i]
                    },
                    |_, l, r| {
                        parents.set(parents.get() + 1);
                        merkle_parent(&CHAIN, l, r)
                    },
                );
                let most = 4 << SKIP;
                assert!(parents.get() <= FRONTIER_DEPTH + most && reads.get() <= most, "count={count} index={index}: {} parents, {} leaves", parents.get(), reads.get());
                let rebuilt = Cell::new(0usize);
                let reference = path::<FRONTIER_DEPTH>(&leaves[..count], index, &empty, top, |_, l, r| {
                    rebuilt.set(rebuilt.get() + 1);
                    merkle_parent(&CHAIN, l, r)
                });
                assert_eq!(cached, reference);
                assert!(rebuilt.get() >= count - 1, "the rebuilt path hashes every interior node");
            }
        }
    }
}

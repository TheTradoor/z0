//! What a wallet needs from its node to build a payment witness: eligible anchors, the note-tree
//! membership path of a commitment under an anchor, the origin record with its path in the
//! origin snapshot at a reference height r, and the exact `TransportContext` for (anchor, r).
//!
//! The ledger keeps only tree frontiers, so the node keeps the leaves of the best chain in order
//! ([`LeafIndex`], rebuilt from the stored block bodies on open and updated after every block or
//! reorg). Leaf i of the note tree and leaf i of the origin tree describe the same note (the
//! ledger appends both from one list: reward outputs first, then payment outputs in block order,
//! then the notes of stake transactions: bond commitments (with an unusable ordinary origin
//! record), exit outputs (ordinary) and claim notes (reward), in stake-section order).
//! Every path is checked against the root the ledger itself recorded before it is returned.
//! The interior nodes of both trees are kept beside the leaves (`z0_ledger::paths`), so a path
//! costs O(depth) hashes whatever the size of the chain.
//!
//! Privacy: asking for the path of a commitment tells the node which note the wallet is about to
//! spend. That is acceptable only for the wallet's OWN node (local, authenticated RPC); a wallet
//! must not ask a third-party node. The RPC is read-only.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use z0_ledger::paths::{NoteTree, OriginTree};
use z0_ledger::stake::stake_leaf;
use z0_ledger::{BlockBody, BlockId, Ledger, StakeTx};
use z0_relation::{ChainId, Digest64, TransportContext, OriginKindClaim, OriginRecord, PaymentStatement};


/// One leaf of the best chain's note and origin trees (the same index in both).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub commitment: Digest64,
    /// Height of the block that created the note.
    pub height: u64,
    /// Reward output (true) or payment output (false): the origin record's kind.
    pub reward: bool,
    /// Creation protocol version recorded in the origin record.
    pub creation_protocol: u32,
}

/// Best-chain leaves in ledger order. Leaves the ledger has archived are read back from it; the
/// tree nodes are kept on disk when the index has a directory (`set_dir`).
#[derive(Default)]
pub struct LeafIndex {
    /// Height of `heights[0]`.
    from: u64,
    /// (block id, leaf count after that block) from `from` on: the heights a reorganization
    /// can still disconnect.
    heights: VecDeque<(BlockId, usize)>,
    /// Index of `leaves[0]`.
    first: usize,
    leaves: VecDeque<Leaf>,
    /// Leaf index of each commitment in `leaves`.
    by_commitment: Commitments,
    /// Interior nodes of the note and origin trees.
    trees: Option<Trees>,
    dir: Option<PathBuf>,
}

/// Leaf index by commitment, keyed by its first 8 bytes (a quarter of the memory of a full key).
/// A commitment whose prefix an earlier, different one took is kept whole in `collided`.
#[derive(Default)]
struct Commitments {
    by_prefix: HashMap<u64, usize>,
    collided: HashMap<Digest64, usize>,
}

fn prefix(c: &Digest64) -> u64 {
    u64::from_le_bytes(c[..8].try_into().expect("8 bytes"))
}

impl Commitments {
    /// Record `c` as leaf `index`, unless it is already there; `at(i)` is the commitment of an
    /// earlier leaf.
    fn insert(&mut self, index: usize, c: &Digest64, at: impl Fn(usize) -> Option<Digest64>) {
        let first = *self.by_prefix.entry(prefix(c)).or_insert(index);
        if first != index && at(first).is_some_and(|x| x != *c) {
            self.collided.entry(*c).or_insert(index);
        }
    }

    fn find(&self, c: &Digest64, at: impl Fn(usize) -> Option<Digest64>) -> Option<usize> {
        self.collided.get(c).copied().or_else(|| self.by_prefix.get(&prefix(c)).copied().filter(|&i| at(i) == Some(*c)))
    }

    /// Forget leaf `c` if it was recorded at an index from `count` on.
    fn remove_from(&mut self, count: usize, c: &Digest64) {
        if self.collided.get(c).is_some_and(|i| *i >= count) {
            self.collided.remove(c);
        }
        if self.by_prefix.get(&prefix(c)).is_some_and(|i| *i >= count) {
            self.by_prefix.remove(&prefix(c));
        }
    }

    /// Forget leaf `index`, `c` (it moved to the ledger's archive).
    fn forget(&mut self, index: usize, c: &Digest64) {
        if self.collided.get(c) == Some(&index) {
            self.collided.remove(c);
        }
        if self.by_prefix.get(&prefix(c)) == Some(&index) {
            self.by_prefix.remove(&prefix(c));
        }
    }

    fn heap_bytes(&self) -> usize {
        self.by_prefix.capacity() * (size_of::<u64>() + size_of::<usize>() + 1) + self.collided.capacity() * (size_of::<Digest64>() + size_of::<usize>() + 1)
    }
}

struct Trees {
    /// What an origin record takes from the chain: chain id, validation tag, note version.
    chain: (ChainId, [u8; 32], u16),
    note: NoteTree,
    origin: OriginTree,
}

impl Trees {
    fn new(chain: (ChainId, [u8; 32], u16), dir: Option<&Path>, len: usize) -> std::io::Result<Self> {
        Ok(match dir {
            None => Self { chain, note: NoteTree::new(chain.0), origin: OriginTree::new(chain.0) },
            Some(d) => Self { chain, note: NoteTree::on_disk(chain.0, d, len)?, origin: OriginTree::on_disk(chain.0, d, len)? },
        })
    }

    fn record(&self, leaf: &Leaf) -> Digest64 {
        leaf_record(&self.chain.0, &self.chain.1, self.chain.2, leaf).commitment()
    }
}

/// A note commitment's membership path under the anchor at `anchor_height`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotePath {
    pub leaf_index: u64,
    pub siblings: Vec<Digest64>,
    pub anchor_height: u64,
    pub anchor: Digest64,
    pub note_count: u64,
}

/// An origin record (as its public fields) with its path in the origin snapshot at
/// `reference_height`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginPath {
    pub index: u64,
    pub leaf: Leaf,
    /// The chain's note version: a field of every origin record.
    pub note_version: u16,
    pub validation_tag: [u8; 32],
    pub siblings: Vec<Digest64>,
    pub reference_height: u64,
    pub origin_count: u64,
    pub origin_root: Digest64,
}

/// An eligible anchor at the tip: a final note root within the anchor window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub height: u64,
    pub root: Digest64,
    pub note_count: u64,
}

/// What the parts of the index hold, for a checkpoint.
pub struct LeafParts {
    pub from: u64,
    pub heights: Vec<(BlockId, u64)>,
    pub first: u64,
    pub leaves: Vec<Leaf>,
}

z0_ledger::snap_struct!(Leaf { commitment, height, reward, creation_protocol });
z0_ledger::snap_struct!(LeafParts { from, heights, first, leaves });

const UNREADABLE: &str = "an archived leaf cannot be read";

impl LeafIndex {
    /// Keep the tree nodes in files of `dir` (cleared). Only before the first update.
    pub fn set_dir(&mut self, dir: &Path) {
        self.dir = Some(dir.to_path_buf());
        self.trees = None;
    }

    /// Leaf `i`, from memory or the ledger's archive.
    fn leaf(&self, ledger: &Ledger, i: usize) -> Option<Leaf> {
        if i >= self.first {
            return self.leaves.get(i - self.first).cloned();
        }
        let (commitment, height, creation_protocol, kind) = ledger.archived_leaf(i as u64)?;
        Some(Leaf { commitment, height, reward: kind == OriginKindClaim::Reward, creation_protocol })
    }

    /// Bring the index to the ledger's best chain: drop heights whose block left the best chain,
    /// then append the leaves of every new best-chain block from its stored body.
    /// `load` returns the body and stake section of a stored block by id (z0d reads it from the
    /// block store on disk); proofs may be left out, only statements are read.
    pub fn update(&mut self, ledger: &Ledger, load: impl Fn(&BlockId) -> Option<(BlockBody, Vec<StakeTx>)>) -> Result<(), String> {
        let tip = ledger.tip_height();
        let mut keep = (self.from + self.heights.len() as u64).min(tip + 1);
        while keep > self.from && ledger.block_at(keep - 1) != Some(self.heights[(keep - 1 - self.from) as usize].0) {
            keep -= 1;
        }
        if keep == self.from && self.from > 0 {
            return Err("the best chain left the witness index below its oldest height".into());
        }
        self.heights.truncate((keep - self.from) as usize);
        let count = self.heights.back().map_or(0, |h| h.1);
        if count < self.first {
            return Err("the best chain left the witness index below its oldest leaf".into());
        }
        for (i, leaf) in self.leaves.drain(count - self.first..).enumerate() {
            self.by_commitment.remove_from(count + i, &leaf.commitment);
        }
        let params = ledger.params();
        let chain = (params.chain_id, params.validation_tag, ledger.note_version());
        if self.trees.as_ref().map(|t| t.chain) != Some(chain) {
            self.trees = Some(Trees::new(chain, self.dir.as_deref(), 0).map_err(|e| format!("witness tree files: {e}"))?);
        }
        if let Some(trees) = &mut self.trees {
            trees.note.truncate(count.min(trees.note.len())).map_err(|e| e.to_string())?;
            trees.origin.truncate(count.min(trees.origin.len())).map_err(|e| e.to_string())?;
        }
        for h in keep..=tip {
            let id = ledger.block_at(h).ok_or("best chain shorter than its tip")?;
            let mut add = |commitment: Digest64, reward, creation_protocol| {
                let index = self.first + self.leaves.len();
                let (first, leaves) = (self.first, &self.leaves);
                self.by_commitment.insert(index, &commitment, |i| leaves.get(i.checked_sub(first)?).map(|l| l.commitment));
                self.leaves.push_back(Leaf { commitment, height: h, reward, creation_protocol });
            };
            if h == 0 {
                // Emission v2: the genesis premine notes (none on the dev rule), ordinary origins
                // (the premine is unlocked: no reward maturity).
                for c in &ledger.genesis_body().reward_outputs {
                    add(*c, false, params.protocol_version);
                }
            } else {
                let (body, stake) = load(&id).ok_or("best-chain block missing from the store")?;
                // The claim notes of reward accounts come last and have an ordinary origin.
                let notes = body.reward_outputs.len().saturating_sub(ledger.reward_claim_count(&body.reward_openings));
                for (i, c) in body.reward_outputs.iter().enumerate() {
                    add(*c, i < notes, params.protocol_version);
                }
                for tx in &body.payments {
                    let s = PaymentStatement::from_bytes(&tx.statement).map_err(|_| "connected payment statement does not decode")?;
                    for o in &s.outputs {
                        add(o.commitment, false, s.protocol_version);
                    }
                }
                for tx in &stake {
                    if let Some((commitment, reward, protocol)) = stake_leaf(tx).map_err(|_| "connected stake statement does not decode")? {
                        add(commitment, reward, protocol);
                    }
                }
            }
            self.heights.push_back((id, self.first + self.leaves.len()));
        }
        let len = self.len();
        if len as u64 != ledger.note_count() {
            return Err(format!("leaf index has {len} leaves, ledger {}", ledger.note_count()));
        }
        let mut trees = self.trees.take();
        let failed = Cell::new(false);
        let leaf = |i: usize| {
            self.leaf(ledger, i).unwrap_or_else(|| {
                failed.set(true);
                Leaf { commitment: [0; 64], height: 0, reward: false, creation_protocol: 0 }
            })
        };
        let mut result = Ok(());
        if let Some(trees) = &mut trees {
            let before = trees.note.len().min(trees.origin.len());
            let extended = trees.note.extend(len, |i| leaf(i).commitment).and_then(|_| {
                let Trees { chain: (id, tag, version), origin, .. } = trees;
                origin.extend(len, |i| leaf_record(id, tag, *version, &leaf(i)).commitment())
            });
            if extended.is_err() || failed.get() {
                let _ = trees.note.truncate(before);
                let _ = trees.origin.truncate(before);
                result = Err(extended.err().map_or(UNREADABLE.to_string(), |e| format!("witness tree files: {e}")));
            }
        }
        self.trees = trees;
        result?;
        self.trim(ledger);
        Ok(())
    }

    /// Forget what the ledger can no longer disconnect (heights) or keeps itself (leaves).
    fn trim(&mut self, ledger: &Ledger) {
        while self.from < ledger.reorg_base() && self.heights.len() > 1 {
            self.heights.pop_front();
            self.from += 1;
        }
        let archived = ledger.archived_leaves() as usize;
        while self.first < archived {
            let Some(leaf) = self.leaves.pop_front() else { break };
            self.by_commitment.forget(self.first, &leaf.commitment);
            self.first += 1;
        }
        if self.leaves.capacity() > 2 * self.leaves.len() + 1024 {
            self.leaves.shrink_to_fit();
        }
    }

    pub fn len(&self) -> usize {
        self.first + self.leaves.len()
    }

    /// Approximate heap bytes.
    pub fn heap_bytes(&self) -> usize {
        let trees = self.trees.as_ref().map_or(0, |t| t.note.heap_bytes() + t.origin.heap_bytes());
        self.leaves.capacity() * size_of::<Leaf>()
            + self.by_commitment.heap_bytes()
            + self.heights.capacity() * size_of::<(BlockId, usize)>()
            + trees
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Leaf index of `commitment` on the best chain.
    pub fn find(&self, ledger: &Ledger, commitment: &Digest64) -> Option<usize> {
        let (first, leaves) = (self.first, &self.leaves);
        self.by_commitment
            .find(commitment, |i| leaves.get(i.checked_sub(first)?).map(|l| l.commitment))
            .or_else(|| ledger.find_archived_commitment(commitment).map(|i| i as usize))
    }

    /// Leaf count after the best-chain block at `height`.
    pub fn count_at(&self, ledger: &Ledger, height: u64) -> Option<usize> {
        ledger.note_count_at(height).and_then(|c| usize::try_from(c).ok())
    }

    pub fn note_path(&self, ledger: &Ledger, commitment: &Digest64, anchor_height: u64) -> Result<NotePath, String> {
        let anchor = ledger.note_root_at(anchor_height).ok_or("anchor height above the tip")?;
        let count = self.count_at(ledger, anchor_height).ok_or("anchor height above the tip")?;
        let index = self.find(ledger, commitment).ok_or("unknown note commitment on the best chain")?;
        if index >= count {
            return Err("note is not in the tree at that anchor height (created later)".into());
        }
        let trees = self.trees.as_ref().ok_or("index out of range")?;
        let failed = Cell::new(false);
        let at = |i: usize| match self.leaf(ledger, i) {
            Some(l) => l.commitment,
            None => {
                failed.set(true);
                [0; 64]
            }
        };
        let path = trees.note.path(count, index, at);
        if failed.get() {
            return Err(UNREADABLE.into());
        }
        let (root, siblings) = path.ok_or("index out of range")?;
        if root != anchor {
            return Err("internal: rebuilt note root differs from the ledger's".into());
        }
        Ok(NotePath { leaf_index: index as u64, siblings, anchor_height, anchor, note_count: count as u64 })
    }

    pub fn origin_path(&self, ledger: &Ledger, commitment: &Digest64, reference_height: u64) -> Result<OriginPath, String> {
        let (origin_count, origin_root) = ledger.origin_snapshot_at(reference_height).ok_or("reference height above the tip")?;
        let index = self.find(ledger, commitment).ok_or("unknown note commitment on the best chain")?;
        if index as u64 >= origin_count {
            return Err("note is not in the origin snapshot at that reference height".into());
        }
        let p = ledger.params();
        let note_version = ledger.note_version();
        let trees = self.trees.as_ref().filter(|t| t.chain == (p.chain_id, p.validation_tag, note_version)).ok_or("index out of range")?;
        let count = usize::try_from(origin_count).map_err(|_| "index out of range")?;
        let failed = Cell::new(false);
        let at = |i: usize| match self.leaf(ledger, i) {
            Some(l) => trees.record(&l),
            None => {
                failed.set(true);
                [0; 64]
            }
        };
        let path = trees.origin.path(count, index, at);
        if failed.get() {
            return Err(UNREADABLE.into());
        }
        let (root, siblings) = path.ok_or("index out of range")?;
        if root != origin_root {
            return Err("internal: rebuilt origin root differs from the ledger's".into());
        }
        Ok(OriginPath {
            index: index as u64,
            leaf: self.leaf(ledger, index).ok_or(UNREADABLE)?,
            note_version,
            validation_tag: p.validation_tag,
            siblings,
            reference_height,
            origin_count,
            origin_root,
        })
    }

    /// Make the tree files durable (before a checkpoint records the index).
    pub fn sync(&self) -> std::io::Result<()> {
        match &self.trees {
            Some(t) => {
                t.note.sync()?;
                t.origin.sync()
            }
            None => Ok(()),
        }
    }

    pub fn parts(&self) -> LeafParts {
        LeafParts {
            from: self.from,
            heights: self.heights.iter().map(|(id, n)| (*id, *n as u64)).collect(),
            first: self.first as u64,
            leaves: self.leaves.iter().cloned().collect(),
        }
    }

    /// The index of a checkpoint: `parts`, with the tree files of `dir` cut back to its leaves.
    pub fn from_parts(ledger: &Ledger, parts: LeafParts, dir: &Path) -> Result<Self, String> {
        let p = ledger.params();
        let chain = (p.chain_id, p.validation_tag, ledger.note_version());
        let len = parts.first as usize + parts.leaves.len();
        let trees = Trees::new(chain, Some(dir), len).map_err(|e| format!("witness tree files: {e}"))?;
        if trees.note.len() != len || trees.origin.len() != len {
            return Err("witness tree files do not match the checkpoint".into());
        }
        let mut index = Self {
            from: parts.from,
            heights: parts.heights.into_iter().map(|(id, n)| (id, n as usize)).collect(),
            first: parts.first as usize,
            leaves: VecDeque::new(),
            by_commitment: Commitments::default(),
            trees: Some(trees),
            dir: Some(dir.to_path_buf()),
        };
        for leaf in parts.leaves {
            let i = index.first + index.leaves.len();
            let (first, leaves) = (index.first, &index.leaves);
            index.by_commitment.insert(i, &leaf.commitment, |k| leaves.get(k.checked_sub(first)?).map(|l| l.commitment));
            index.leaves.push_back(leaf);
        }
        Ok(index)
    }
}

/// The origin record the ledger appended for `leaf` on a chain with this note version.
pub fn leaf_record(chain: &[u8; 32], tag: &[u8; 32], note_version: u16, leaf: &Leaf) -> OriginRecord {
    let kind = if leaf.reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
    OriginRecord::new(*chain, leaf.commitment, note_version, leaf.creation_protocol, *tag, leaf.height, kind)
}

/// Anchors a payment proven now (reference height `reference` <= tip) can use if it is mined on
/// top of the current tip: note roots at heights `<= min(branch final height, reference)` and
/// within `anchor_window` of the tip (`Ledger::is_eligible_anchor_at`). Newest first, at most `max`.
pub fn eligible_anchors(ledger: &Ledger, index: &LeafIndex, reference: u64, max: usize) -> Vec<Anchor> {
    let tip = ledger.tip_height();
    if reference > tip {
        return Vec::new();
    }
    let high = ledger.branch_final_height(tip).min(reference);
    let low = tip.saturating_sub(ledger.params().anchor_window);
    let mut out = Vec::new();
    let mut h = high;
    while h >= low && out.len() < max {
        if let (Some(root), Some(count)) = (ledger.note_root_at(h), index.count_at(ledger, h)) {
            out.push(Anchor { height: h, root, note_count: count as u64 });
        }
        if h == 0 {
            break;
        }
        h -= 1;
    }
    out
}

/// The exact context a payment with `anchor` proven at reference height `reference` is verified
/// against when it is admitted on top of the current tip (`Ledger::context_at`). Refuses a
/// reference outside the payment window or an anchor that is not eligible for it.
pub fn payment_context(ledger: &Ledger, anchor: Digest64, reference: u64) -> Result<TransportContext, String> {
    let tip = ledger.tip_height();
    if !ledger.reference_in_window(tip, reference) {
        return Err(format!("reference height {reference} is outside the payment window of the tip {tip}"));
    }
    if !ledger.is_eligible_anchor_at(&anchor, tip, reference) {
        return Err("anchor is not eligible for that reference height at the tip".into());
    }
    ledger.context_at(anchor, reference).ok_or_else(|| "reference height above the tip".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitments_sharing_a_prefix_are_told_apart() {
        let (a, mut b, c) = ([1u8; 64], [1u8; 64], [2u8; 64]);
        b[63] = 9;
        let (mut index, mut leaves) = (Commitments::default(), Vec::<Digest64>::new());
        for x in [a, b, c, a, b] {
            index.insert(leaves.len(), &x, |i| leaves.get(i).copied());
            leaves.push(x);
        }
        fn at(l: &[Digest64]) -> impl Fn(usize) -> Option<Digest64> + '_ {
            move |i| l.get(i).copied()
        }
        assert_eq!([a, b, c].map(|x| index.find(&x, at(&leaves))), [Some(0), Some(1), Some(2)]);
        let mut d = a;
        d[40] = 7;
        assert_eq!(index.find(&d, at(&leaves)), None);
        // Drop leaves 1.. (a reorganization): only `a` is left.
        for l in leaves.drain(1..) {
            index.remove_from(1, &l);
        }
        assert_eq!([a, b, c].map(|x| index.find(&x, at(&leaves))), [Some(0), None, None]);
        index.insert(leaves.len(), &b, |i| leaves.get(i).copied());
        leaves.push(b);
        assert_eq!(index.find(&b, at(&leaves)), Some(1));
        // Leaf 0 moves to the archive: `b` keeps its own entry.
        index.forget(0, &a);
        assert_eq!(index.find(&a, at(&leaves)), None);
        assert_eq!(index.find(&b, at(&leaves)), Some(1));
    }
}

//! z0 ledger state machine.
//!
//! Owns the authenticated-state half of a private payment that the proof cannot supply
//! (docs/private-transition-state.md): the note commitment tree, the origin tree, the spent
//! nullifier set, anchor history, finality and branch changes. Every proof is checked against a
//! context the ledger derives itself; nothing about anchors, origin snapshots, heights or spent
//! status is taken from a submitter.
//!
//! Rules implemented here:
//! * A block at height h extends a known parent at h - 1. Its payments are validated in order
//!   against the parent state: canonical statement, chain/protocol/tag, every nullifier absent
//!   from the branch and unique within the block, reference height in the payment window, anchor
//!   eligible, and the proof verified against the ledger-derived `TransportContext`.
//! * Reference height: every payment names the height r it was proven against. The ledger
//!   requires r <= parent and parent - r <= payment_window, and builds the context with
//!   `parent_height = r` and the origin snapshot recorded at r on the active branch. This is
//!   sound for later inclusion because the relation's only uses of the height are monotone
//!   (reward maturity at r+1, ordinary origin height <= r) and the origin tree is append-only,
//!   so a record in the snapshot at r stays in the history. Nullifiers are checked against the
//!   spent set at the actual parent.
//! * Anchor eligibility: the anchor equals the note-tree root after some block h' on the active
//!   branch with h' <= the branch's final height at the parent, h' <= r and
//!   parent - h' <= anchor_window. The branch's final height is
//!   `max(parent - finality_depth, checkpoint-final height of the branch)`
//!   (`branch_final_height`), a function of the block's own ancestry. The node's local
//!   `finalized_height` is never used: it depends on the branches a node has seen, and using it
//!   would let one block be valid on some nodes and invalid on others. This enforces the rule
//!   that newly created outputs cannot be spent onward before finality.
//! * Invalid blocks: only a refusal that is a fault of the block itself
//!   (`LedgerError::is_block_fault`) marks its id invalid for good. Refusals that depend on the
//!   node (finalized height, unknown parent, internal errors) are not remembered.
//! * Every accepted output (reward outputs first, then payment outputs in block order) is
//!   appended to the note tree and gets an origin record (chain, commitment, note version 2,
//!   statement protocol version, validation tag, block height, kind) in the origin tree, so the
//!   proof's origin and maturity checks run against ledger-created history.
//! * Duplicate commitments: a block is refused if any leaf it creates (reward output, payment
//!   output, bond leaf, exit output, claim note) is already in the note tree on the active branch
//!   or appears twice in the block (`LedgerError::DuplicateCommitment`). Two equal leaves would
//!   open to one note that can be spent only once (Monero's burning bug). Disconnecting a block
//!   releases its leaves, so a competing branch may create the same commitment.
//! * Reward outputs are refused unless a `RewardPolicy` accepts them. `NoIssuance` refuses all
//!   of them; `issuance::SplitIssuance` is the 60/30/10 rule. The policy is given the cumulative
//!   issuance before the block and reports what the block issues; the ledger keeps the
//!   cumulative total per block (reverted with the block on reorg, part of `state_digest`) and
//!   refuses any block that would take it above `z0_core::ISSUANCE_CAP`.
//! * Branch changes disconnect to the fork point and connect the new branch, re-validating every
//!   block. A failure restores the previous branch exactly. Nothing at or below the finalized
//!   height can be disconnected.
//! * Finality is only advanced by an explicit `finalize(height)` call. It bounds reorganization
//!   and pruning on this node and is not a validity rule. With staking-checkpoint
//!   finality configured (`set_finality`, S2a, see `finality`), the ledger tracks justified and
//!   final checkpoints per branch from the vote batches in blocks, and the node finalizes
//!   `max(checkpoint_final_height, tip - depth)`.
//!
//! Open (not claimed): authoritative finality source, issuance rules, fee destination, production
//! limits, power-loss durability guarantees beyond fsync, and the zero-knowledge / PQ128 status of
//! whatever proof verifier is plugged in.

pub mod finality;
pub mod governance;
mod journal;
pub mod issuance;
pub mod paths;
pub mod registry;
pub mod stake;

/// The accounting crate the ledger is built on (amounts and epoch supply types in its API).
pub use z0_core;

pub use registry::{BurnKind, BurnRecord, RegistryEntry, RegistryParams, RegistryReject};
pub use journal::{decode_block_body, decode_body, encode_block_body, encode_body, DurableLedger, JournalError, RecoveryReport};
pub use stake::{
    BondRecord, EvidenceStatement, NoStakeVerifier, SlashRecord, StakeKind, UnbondRecord, StakeParams, StakeProofVerifier, StakeReject,
    StakeSuite, StakeSummary, StakeTx, Tally, VoteRecord, DEFAULT_STAKE_PROOF_SUITE,
};
#[cfg(feature = "dev-stake-native")]
pub use stake::{NativeStakeVerifier, NativeStakeVerifierFor};

use std::collections::{HashMap, HashSet};
use std::fmt;

use sha3::{Digest, Sha3_512};
use z0_core::{Amount, BlockBudget, EmissionParams, EpochSupplyState};
use z0_relation::{
    ChainId, CommitmentFrontier, Digest64, TransportContext, OriginFrontier, OriginKindClaim, OriginRecord,
    PaymentStatement, MAX_FRONTIER_BATCH, MAX_STATEMENT_BYTES, RECIPIENT_NOTE_VERSION,
};

pub type BlockId = Digest64;

/// Parent value of the genesis block.
pub const NO_PARENT: BlockId = [0; 64];
/// Provisional limits, not production consensus parameters.
pub const MAX_BLOCK_PAYMENTS: usize = 256;
pub const MAX_BLOCK_REWARD_OUTPUTS: usize = 64;
/// Absolute ceiling on any proof a network may allow (the record bound of the journal and the
/// store). It is never a default: a network that wants proofs this large lists them per suite
/// in its [`BlockLimits`] (the legacy dev network, [`BlockLimits::legacy_dev`]).
pub const MAX_PROOF_BYTES: usize = 1 << 30;

/// Proof limit of a suite the network's [`BlockLimits`] does not list (and of every suite under
/// `BlockLimits::default()`), at most the block byte limit. Larger proofs need an explicit limit
/// from the profile.
pub const DEFAULT_PROOF_LIMIT: usize = 32 << 20;

/// Consensus size limits of a network (mainnet-plan phase 5): a block byte limit and a proof
/// byte limit per proof suite, on top of the fixed caps. Default: no block byte limit and
/// [`DEFAULT_PROOF_LIMIT`] per proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockLimits {
    /// Largest block body in bytes, as [`encode_block_body`] encodes it (rewards, payments and
    /// the stake section). `None` = no byte limit.
    pub max_block_bytes: Option<usize>,
    /// Largest payment proof in bytes, per payment suite (at most [`MAX_PROOF_BYTES`]).
    /// Unlisted suites: [`DEFAULT_PROOF_LIMIT`], at most `max_block_bytes`.
    pub payment_proof_bytes: Vec<(u16, usize)>,
    /// Largest stake proof in bytes, per stake suite (at most
    /// [`stake::MAX_STAKE_PROOF_BYTES`]). Unlisted suites: [`DEFAULT_PROOF_LIMIT`], at most
    /// `max_block_bytes`.
    pub stake_proof_bytes: Vec<(u16, usize)>,
}

impl BlockLimits {
    /// The legacy dev network (no profile): suite 1 payment and stake proofs up to the absolute
    /// ceiling, as that network always allowed. Stated here so that no other network inherits it.
    pub fn legacy_dev() -> Self {
        Self {
            max_block_bytes: None,
            payment_proof_bytes: vec![(DEFAULT_PROOF_SUITE, MAX_PROOF_BYTES)],
            stake_proof_bytes: vec![(stake::DEFAULT_STAKE_PROOF_SUITE, stake::MAX_STAKE_PROOF_BYTES)],
        }
    }

    /// Largest payment proof of `suite`.
    pub fn payment_proof_limit(&self, suite: u16) -> usize {
        let cap = self.unlisted_cap();
        self.payment_proof_bytes.iter().find(|(s, _)| *s == suite).map_or(cap, |(_, n)| (*n).min(MAX_PROOF_BYTES))
    }

    /// Largest stake proof of `suite`.
    pub fn stake_proof_limit(&self, suite: u16) -> usize {
        let cap = self.unlisted_cap();
        self.stake_proof_bytes
            .iter()
            .find(|(s, _)| *s == suite)
            .map_or(cap, |(_, n)| (*n).min(stake::MAX_STAKE_PROOF_BYTES))
    }

    fn unlisted_cap(&self) -> usize {
        self.max_block_bytes.map_or(DEFAULT_PROOF_LIMIT, |m| m.min(DEFAULT_PROOF_LIMIT))
    }

    /// Whether a block body of `bytes` encoded bytes is within the limit.
    pub fn block_fits(&self, bytes: usize) -> bool {
        self.max_block_bytes.is_none_or(|m| bytes <= m)
    }
}
/// Upper bound of `RegistryParams::max_per_block`.
pub const MAX_BLOCK_REGISTRATIONS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    /// Maximum age (in blocks, relative to the parent) of an eligible anchor. Provisional.
    pub anchor_window: u64,
    /// Maximum age (in blocks, relative to the parent) of a payment's reference height. 0 means
    /// a payment must be proven against the exact parent. Provisional.
    pub payment_window: u64,
}

/// One private payment as carried in a block: canonical public statement, proof bytes and the
/// reference height the proof's context was taken at (bound into the block id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentTx {
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
    pub reference_height: u64,
    /// Proof system the proof is for (AG-1). [`DEFAULT_PROOF_SUITE`] (the OpenVM suite,
    /// the only one before suites existed) is not encoded anywhere, so blocks, journals and
    /// payment ids made before this field existed keep their exact bytes and ids; any other suite
    /// adds a trailing suite section (see `block_id_full`).
    pub proof_suite: u16,
}

/// Suite 1: the OpenVM payment verifier (network.json `payments` pins).
pub const DEFAULT_PROOF_SUITE: u16 = 1;

impl PaymentTx {
    /// A payment for the default suite.
    pub fn new(statement: Vec<u8>, proof: Vec<u8>, reference_height: u64) -> Self {
        Self { statement, proof, reference_height, proof_suite: DEFAULT_PROOF_SUITE }
    }
}

/// `(index, suite)` of every payment of `payments` whose suite is not the default, in order.
pub fn non_default_suites(payments: &[PaymentTx]) -> Vec<(u32, u16)> {
    payments
        .iter()
        .enumerate()
        .filter(|(_, t)| t.proof_suite != DEFAULT_PROOF_SUITE)
        .map(|(i, t)| (i as u32, t.proof_suite))
        .collect()
}

/// One registered payment proof suite: the verifier for `(protocol_version, suite)` and the
/// block heights it is valid at (`activation_height <= h`, and `h < sunset_height` if set).
pub struct PaymentSuite {
    pub suite: u16,
    pub protocol_version: u32,
    pub activation_height: u64,
    pub sunset_height: Option<u64>,
    pub verifier: Box<dyn PaymentProofVerifier>,
}

impl PaymentSuite {
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.sunset_height.is_none_or(|s| height < s)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockBody {
    /// Opaque commitment from the consensus layer (work header, checkpoint data). Not
    /// interpreted here; it only makes the block identity depend on it.
    pub header_commitment: [u8; 64],
    /// New reward note commitments. Refused unless the `RewardPolicy` accepts them.
    pub reward_outputs: Vec<Digest64>,
    pub payments: Vec<PaymentTx>,
    /// Public openings of the reward notes, same order as `reward_outputs`
    /// (`issuance::RewardOpening` bytes). Interpreted only by the `RewardPolicy`.
    pub reward_openings: Vec<Vec<u8>>,
}

/// Verifies one payment proof against the context derived by the ledger. Implementations must
/// pin their own program/key material; the ledger never supplies or accepts a verdict.
pub trait PaymentProofVerifier: Send + Sync {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String>;
}

/// Decides whether a block may create reward notes. `issuance::SplitIssuance` is the 60/30/10 rule.
pub trait RewardPolicy: Send + Sync {
    /// As `check`, given the block's budget under the epoch staking model
    /// (`EpochSupplyState::block_budget`: the subsidy clipped to the capacity left after the
    /// open staking budgets are reserved). The ledger calls this one. The default ignores the
    /// budget and calls `check` (test policies).
    fn check_budget(
        &self,
        height: u64,
        issued_before: u64,
        _budget: &BlockBudget,
        header_commitment: &[u8; 64],
        reward_outputs: &[Digest64],
        reward_openings: &[Vec<u8>],
    ) -> Result<u64, String> {
        self.check(height, issued_before, header_commitment, reward_outputs, reward_openings)
    }

    /// Fees rule: fees go to the miner. Called after every payment
    /// and stake transaction of the block is staged, with their total `fees` (atoms). Fees are
    /// not issuance: they move existing value to the miner. The default accepts anything (test
    /// policies); `issuance::SplitIssuance` requires the miner note to be exactly
    /// `budget.miner() + fees`.
    fn check_fees(&self, _budget: &BlockBudget, _fees: u64, _reward_openings: &[Vec<u8>]) -> Result<(), String> {
        Ok(())
    }

    /// The capability the chain's rules fix for a reward role: the development capability
    /// (`slot` 0), founder 1 or 2 (`slot` 1 or 2), the launch reserve (`slot` 0). A block of a
    /// note version 3 chain does not carry these capabilities (`issuance::CompactRewardOpening`);
    /// the ledger takes them from here. `None`: this policy fixes no capability for it.
    fn fixed_capability(&self, _role: issuance::RewardRole, _slot: u8) -> Option<Vec<u8>> {
        None
    }

    /// `issued_before` is the cumulative native issuance (atoms) on this branch up to and
    /// including the parent block. On success, returns the atoms this block issues; the ledger
    /// adds it to the cumulative counter and refuses any total above `z0_core::ISSUANCE_CAP`.
    fn check(
        &self,
        height: u64,
        issued_before: u64,
        header_commitment: &[u8; 64],
        reward_outputs: &[Digest64],
        reward_openings: &[Vec<u8>],
    ) -> Result<u64, String>;
}

/// Refuses every reward output. The only policy shipped for non-test use.
pub struct NoIssuance;

impl RewardPolicy for NoIssuance {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], reward_outputs: &[Digest64], reward_openings: &[Vec<u8>]) -> Result<u64, String> {
        if reward_outputs.is_empty() && reward_openings.is_empty() {
            Ok(0)
        } else {
            Err("issuance rules are not defined; reward outputs refused".into())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentReject {
    StatementTooLarge,
    ProofTooLarge,
    StatementDecode,
    NotCanonical,
    WrongChain,
    NullifierSpent,
    NullifierRepeated,
    /// Reference height above the parent or older than `payment_window`.
    ReferenceOutOfWindow,
    AnchorNotEligible,
    /// No suite `(protocol_version, proof_suite)` is registered and active at the block height.
    UnknownProofSuite,
    Proof(String),
    /// The statement has the wrong form for this chain: a chain with note version 3 takes
    /// statements with an attachment field (possibly empty), any other chain those without.
    StatementVersion,
    /// The payment's attachment (registrations, burns) is refused (`registry`).
    Registration(RegistryReject),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    UnknownParent,
    UnknownBlock,
    DuplicateBlock,
    KnownInvalid,
    AtOrBelowFinalized,
    BlockLimits,
    Rewards(String),
    Payment { index: usize, reason: PaymentReject },
    /// Stake transaction `index` of the block's stake section.
    Stake { index: usize, reason: StakeReject },
    /// Changing the stake verifier after blocks were connected.
    StakeVerifierLocked,
    /// Changing the payment suites after blocks were connected, or a duplicate / invalid suite.
    PaymentSuitesLocked,
    InvalidPaymentSuites(String),
    /// Changing the stake suites after blocks were connected, or a duplicate / invalid suite.
    StakeSuitesLocked,
    InvalidStakeSuites(String),
    Capacity,
    /// The block creates a note-tree leaf (reward output, payment output, bond leaf, exit output
    /// or claim note) whose commitment is already in the tree on this branch, or creates it twice.
    /// Two equal leaves open to one note, of which only one can ever be spent (the Monero
    /// "burning bug"); honest commitments include a fresh serial and blinding, so they never
    /// collide.
    DuplicateCommitment(Digest64),
    FinalizeOutOfRange,
    HeightExhausted,
    /// Changing the finality rules after blocks were connected.
    FinalityLocked,
    InvalidFinality(String),
    /// Changing the note version or the registry rules after blocks or genesis outputs exist.
    RulesLocked,
    InvalidRules(String),
    Internal(&'static str),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LedgerError {}

impl LedgerError {
    /// Whether this refusal of a block is a fault of the block itself: a deterministic function
    /// of the block and its own ancestry under the chain's fixed rules, so every node reaches it
    /// and the block id may be remembered as invalid for good. Anything else (an unknown parent,
    /// finality reached by this node, an internal error) depends on the node and is never cached,
    /// or two nodes holding the same chain could refuse each other's blocks forever.
    pub fn is_block_fault(&self) -> bool {
        matches!(
            self,
            LedgerError::BlockLimits
                | LedgerError::Rewards(_)
                | LedgerError::Payment { .. }
                | LedgerError::Stake { .. }
                | LedgerError::Capacity
                | LedgerError::DuplicateCommitment(_)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// The block extended the tip and is now the tip.
    Connected,
    /// The block extends another known block; stored for a later `reorganize_to`.
    StoredSideBranch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HeightEntry {
    id: BlockId,
    note_root: Digest64,
    note_count: u64,
    origin_root: Digest64,
    origin_count: u64,
    nullifier_acc: Digest64,
    fees: u128,
    /// Epoch-model supply after this block: cumulative issuance (`<= ISSUANCE_CAP`, coinbase plus
    /// staking claims) and the open staking budgets `B_e` with their claims.
    supply: EpochSupplyState,
    /// Running digest of every stake transaction applied on this branch.
    stake_acc: Digest64,
}

impl HeightEntry {
    fn issued(&self) -> u64 {
        self.supply.cumulative_issued().atomic()
    }
}

struct Undo {
    notes: CommitmentFrontier,
    origins: OriginFrontier,
    nullifiers: Vec<Digest64>,
    /// Note-tree leaves the block created (removed from `commitments` on disconnect).
    created: Vec<Digest64>,
    stake: stake::StakeUndo,
    finality: finality::FinalityUndo,
    registry: registry::RegistryUndo,
    governance: governance::GovernanceUndo,
}

struct StoredBlock {
    parent: BlockId,
    height: u64,
    body: BlockBody,
    stake: Vec<StakeTx>,
}

/// Facts kept per generation of [`FactCache`]; two generations at most (about 8 MiB).
pub const FACT_CACHE_GENERATION: usize = 1 << 16;

/// A bounded set of verified facts. Facts are only a cache: a fact that was
/// dropped is verified again. Two generations give least-recently-used eviction without
/// per-entry bookkeeping: when the current one fills it becomes the previous one, the old
/// previous is dropped, and a fact found in the previous generation is moved back.
#[derive(Default)]
pub struct FactCache {
    current: HashSet<Digest64>,
    previous: HashSet<Digest64>,
}

impl FactCache {
    pub fn contains(&mut self, fact: &Digest64) -> bool {
        if self.current.contains(fact) {
            return true;
        }
        if self.previous.remove(fact) {
            self.insert(*fact);
            return true;
        }
        false
    }

    pub fn insert(&mut self, fact: Digest64) {
        if self.current.len() >= FACT_CACHE_GENERATION {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(fact);
    }

    pub fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct Ledger {
    params: ChainParams,
    /// Payment verifier registry (AG-1); `Ledger::new` registers its verifier as suite 1,
    /// active from height 0 with no sunset.
    suites: Vec<PaymentSuite>,
    rewards: Box<dyn RewardPolicy>,
    /// Stake suite 1 (AG-1): network.json `staking_proofs`, dev-native, or none.
    stake_verifier: Box<dyn StakeProofVerifier>,
    /// Stake suites >= 2 (`set_stake_suites`); empty by default.
    stake_suites: Vec<StakeSuite>,
    blocks: HashMap<BlockId, StoredBlock>,
    invalid: HashSet<BlockId>,
    /// Active branch, index = height.
    chain: Vec<HeightEntry>,
    /// Undo data for active blocks above `finalized`, oldest first.
    undo: Vec<Undo>,
    finalized: u64,
    /// Consensus depth rule for anchor finality (`set_finality_depth`); `None`: only
    /// checkpoint finality (or genesis) makes a note root final for anchors.
    finality_depth: Option<u64>,
    notes: CommitmentFrontier,
    origins: OriginFrontier,
    nullifiers: HashSet<Digest64>,
    /// Every note-tree leaf on the active branch (duplicate-commitment rule).
    commitments: HashSet<Digest64>,
    /// Exact (statement, proof, context) triples already verified. Reuse is allowed by the spec's
    /// exact-key rule; every state predicate is still rechecked.
    proof_facts: FactCache,
    /// Stake registry, vote nullifiers, slashes and tallies of the active branch.
    stake: stake::StakeState,
    /// Verified (kind, statement, proof, context) stake facts and vote signature facts (shared
    /// by admission and blocks).
    stake_facts: std::sync::Mutex<FactCache>,
    /// Staking-checkpoint finality rules (S2a); `None`: off.
    finality_params: Option<finality::FinalityParams>,
    /// Session-key registry, justification, tallies and ejections of the active branch.
    fin: finality::FinalityState,
    /// Encoding version of the notes this chain creates (2, or 3 with `set_note_version`).
    /// The ledger never sees an opening; it writes this version into every origin record, and
    /// the payment proof requires the spent note's opening to have it.
    note_version: u16,
    /// Address registry rules (`set_registry`); `None`: no registry.
    registry_params: Option<RegistryParams>,
    /// Consensus size limits (`set_block_limits`).
    limits: BlockLimits,
    /// Registered capabilities of the active branch.
    registry: registry::RegistryState,
    /// Governance key set and payload policy (`set_governance`); `None`: no registry updates.
    governance: Option<(governance::GovernanceParams, Box<dyn governance::GovernancePolicy>)>,
    /// Registry updates of the active branch.
    gov: governance::GovernanceState,
}

impl Ledger {
    /// Create the chain with an empty genesis block (no subsidy, no payments) at height 0, final.
    pub fn new(
        params: ChainParams,
        genesis_header: [u8; 64],
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
    ) -> Self {
        let body = BlockBody { header_commitment: genesis_header, reward_outputs: vec![], payments: vec![], reward_openings: vec![] };
        let id = block_id(&NO_PARENT, 0, &body);
        let chain_id = params.chain_id;
        let stake_acc = hash(b"z0.ledger.stake-acc.genesis.v1", &[&params.chain_id]);
        let notes = CommitmentFrontier::new(params.chain_id);
        let origins = OriginFrontier::new(params.chain_id);
        let entry = HeightEntry {
            id,
            note_root: notes.snapshot().root(),
            note_count: 0,
            origin_root: origins.snapshot().root(),
            origin_count: 0,
            nullifier_acc: hash(b"z0.ledger.nullifier-acc.genesis.v1", &[&params.chain_id]),
            fees: 0,
            supply: EpochSupplyState::genesis(),
            stake_acc,
        };
        let mut blocks = HashMap::new();
        blocks.insert(id, StoredBlock { parent: NO_PARENT, height: 0, body, stake: vec![] });
        Self {
            suites: vec![PaymentSuite {
                suite: DEFAULT_PROOF_SUITE,
                protocol_version: params.protocol_version,
                activation_height: 0,
                sunset_height: None,
                verifier,
            }],
            params,
            rewards,
            stake_verifier: Box::new(NoStakeVerifier),
            stake_suites: Vec::new(),
            blocks,
            invalid: HashSet::new(),
            chain: vec![entry],
            undo: Vec::new(),
            finalized: 0,
            finality_depth: None,
            notes,
            origins,
            nullifiers: HashSet::new(),
            commitments: HashSet::new(),
            proof_facts: FactCache::default(),
            stake: stake::StakeState::default(),
            stake_facts: std::sync::Mutex::new(FactCache::default()),
            finality_params: None,
            fin: finality::FinalityState::default(),
            note_version: RECIPIENT_NOTE_VERSION,
            registry_params: None,
            registry: registry::RegistryState::new(chain_id),
            limits: BlockLimits::default(),
            governance: None,
            gov: governance::GovernanceState::default(),
        }
    }

    /// The encoding version of the notes this chain creates: 2 (the default) or 3 (version 3
    /// capabilities, openings with a subaddress tag). Only before the first block and before
    /// genesis outputs exist: it is part of the validation rules a replay must reproduce.
    pub fn set_note_version(&mut self, version: u16) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 || self.chain[0].origin_count != 0 {
            return Err(LedgerError::RulesLocked);
        }
        if version != RECIPIENT_NOTE_VERSION && version != z0_relation::TAGGED_NOTE_VERSION {
            return Err(LedgerError::InvalidRules(format!("note version {version}")));
        }
        self.note_version = version;
        Ok(())
    }

    pub fn note_version(&self) -> u16 {
        self.note_version
    }

    /// The full reward openings of a block's `reward_openings`, in the same order.
    ///
    /// On a chain with note version 2 they are the block's bytes (which must be full openings;
    /// the policy parses them). On a chain with note version 3 a block carries the compact forms
    /// (`issuance::CompactRewardOpening`): a fixed recipient (development, founder, launch
    /// reserve) is implied, so its opening must have the implied form and its capability comes
    /// from the reward policy; the miner is named by a registered handle or, when its address is
    /// not registered, by the full opening. The expanded openings are what the reward policy
    /// checks, so amounts, order and recipients follow the same rules in every form.
    ///
    /// Also what RPC serves for a stored block: the registry only grows along a chain, so a
    /// handle that resolved when the block was accepted resolves to the same capability later.
    pub fn expand_reward_openings(&self, openings: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, LedgerError> {
        use issuance::{CompactRewardOpening as C, RewardOpening, RewardRole};
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return Ok(openings.to_vec());
        }
        let refuse = |why: &str| LedgerError::Rewards(why.to_string());
        let mut out = Vec::with_capacity(openings.len());
        for raw in openings {
            let full = match C::from_bytes(raw).map_err(LedgerError::Rewards)? {
                C::Full(o) if o.role == RewardRole::Miner => o,
                C::Full(_) => return Err(refuse("on this chain only the miner's reward opening carries a capability; the others are implied")),
                C::Implied { role, slot, amount, serial, blinding } => {
                    let capability = self.rewards.fixed_capability(role, slot).ok_or_else(|| refuse("no capability is fixed for this reward role and slot"))?;
                    RewardOpening { role, capability, amount, serial, blinding }
                }
                C::ByHandle { handle, amount, serial, blinding } => {
                    let entry = self.registry.get(&handle).ok_or_else(|| refuse("the miner's handle is not registered"))?;
                    RewardOpening { role: RewardRole::Miner, capability: entry.capability.clone(), amount, serial, blinding }
                }
            };
            out.push(full.to_bytes());
        }
        Ok(out)
    }

    /// The form a block of this chain carries for template-built full openings
    /// (`SplitIssuance` / `EmissionIssuance` `rewards_for...`). A chain with note version 2:
    /// unchanged. A chain with note version 3: fixed recipients become implied, and the miner is
    /// named by handle when its capability is registered. The reward outputs do not change.
    pub fn compact_reward_openings(&self, openings: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        use issuance::{CompactRewardOpening as C, RewardOpening, RewardRole, FIXED_REWARD_SLOTS};
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return openings;
        }
        openings
            .into_iter()
            .map(|raw| {
                let Ok(o) = RewardOpening::from_bytes(&raw) else { return raw };
                if o.role == RewardRole::Miner {
                    let Ok(capability) = z0_relation::RecipientCapability::from_bytes(&o.capability, self.params.chain_id) else { return raw };
                    let handle = capability.registry_handle();
                    return match self.registry.get(&handle) {
                        Some(entry) if entry.capability == o.capability => {
                            C::ByHandle { handle, amount: o.amount, serial: o.serial, blinding: o.blinding }.to_bytes()
                        }
                        _ => raw,
                    };
                }
                match FIXED_REWARD_SLOTS.into_iter().find(|s| self.rewards.fixed_capability(o.role, *s).as_deref() == Some(o.capability.as_slice())) {
                    Some(slot) => C::Implied { role: o.role, slot, amount: o.amount, serial: o.serial, blinding: o.blinding }.to_bytes(),
                    None => raw,
                }
            })
            .collect()
    }

    /// On a chain with note version 3 every reward note is a version 3 note. A reward note's
    /// version is that of the capability in its opening (`issuance::RewardOpening`), so every
    /// reward opening must pay a version 3 capability: the origin record says version 3, and
    /// a version 2 note under it could never be spent. Chains with note version 2 are not
    /// checked here and keep their rules exactly.
    fn check_reward_note_versions(&self, openings: &[Vec<u8>]) -> Result<(), LedgerError> {
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return Ok(());
        }
        for raw in openings {
            let opening = issuance::RewardOpening::from_bytes(raw).map_err(LedgerError::Rewards)?;
            let capability = z0_relation::RecipientCapability::from_bytes(&opening.capability, self.params.chain_id)
                .map_err(|e| LedgerError::Rewards(format!("reward capability: {e:?}")))?;
            if capability.version() != z0_relation::TAGGED_CAPABILITY_VERSION {
                return Err(LedgerError::Rewards("this chain pays rewards to version 3 capabilities only".into()));
            }
        }
        Ok(())
    }

    /// Turn the address registry on (docs/short-addresses.md). Only before the first block.
    /// Registered capabilities are version 3, so the chain's note version must be 3.
    pub fn set_registry(&mut self, params: RegistryParams) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return Err(LedgerError::InvalidRules("the registry needs note version 3".into()));
        }
        if params.max_per_block == 0 || params.max_per_block as usize > MAX_BLOCK_REGISTRATIONS {
            return Err(LedgerError::InvalidRules(format!("registrations per block must be 1..={MAX_BLOCK_REGISTRATIONS}")));
        }
        self.registry_params = Some(params);
        Ok(())
    }

    pub fn registry_params(&self) -> Option<&RegistryParams> {
        self.registry_params.as_ref()
    }

    /// Consensus size limits (block bytes, proof bytes per suite). Only before the first block.
    pub fn set_block_limits(&mut self, limits: BlockLimits) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        if limits.max_block_bytes == Some(0) || limits.payment_proof_bytes.iter().chain(&limits.stake_proof_bytes).any(|(_, n)| *n == 0) {
            return Err(LedgerError::InvalidRules("size limits must be positive".into()));
        }
        self.limits = limits;
        Ok(())
    }

    pub fn block_limits(&self) -> &BlockLimits {
        &self.limits
    }

    /// Owner-signed registry updates (`governance`): the genesis key set, threshold and delay,
    /// and the policy that checks the payloads the ledger does not interpret. Only before the
    /// first block.
    pub fn set_governance(
        &mut self,
        params: governance::GovernanceParams,
        policy: Box<dyn governance::GovernancePolicy>,
    ) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        params.validate().map_err(LedgerError::InvalidRules)?;
        self.governance = Some((params, policy));
        Ok(())
    }

    pub fn governance_params(&self) -> Option<&governance::GovernanceParams> {
        self.governance.as_ref().map(|(p, _)| p)
    }

    /// Registry updates of the active branch.
    pub fn governance_state(&self) -> &governance::GovernanceState {
        &self.gov
    }

    /// The context registry updates are signed in.
    pub fn governance_context(&self) -> z0_crypto::Context {
        governance::signing_context(&self.params.chain_id, self.params.protocol_version, &self.params.validation_tag)
    }

    /// `state` after the registry updates of a block at `height`, every rule checked (a
    /// per-branch view for headers checked before the ledger connects them).
    pub fn governance_after(
        &self,
        state: &governance::GovernanceState,
        height: u64,
        stake: &[StakeTx],
    ) -> Result<governance::GovernanceState, governance::GovernanceReject> {
        if !stake.iter().any(|t| t.kind == StakeKind::RegistryUpdate) {
            return Ok(state.clone());
        }
        let (params, policy) = self.governance.as_ref().ok_or(governance::GovernanceReject::NotEnabled)?;
        state.after_block(params, &self.governance_context(), policy.as_ref(), height, stake)
    }

    pub(crate) fn stage_governance(
        &self,
        height: u64,
        tx: &StakeTx,
        staged: &[governance::UpdateRecord],
    ) -> Result<governance::UpdateRecord, governance::GovernanceReject> {
        let (params, policy) = self.governance.as_ref().ok_or(governance::GovernanceReject::NotEnabled)?;
        governance::check_transport(tx)?;
        self.gov.check(params, &self.governance_context(), policy.as_ref(), height, &tx.statement, staged)
    }

    /// The capability registered under `handle` on the active branch.
    pub fn registered(&self, handle: &z0_relation::RegistryHandle) -> Option<&RegistryEntry> {
        self.registry.get(handle)
    }

    /// Number of registered capabilities and the root of their tree.
    pub fn registry_snapshot(&self) -> (u64, Digest64) {
        (self.registry.len(), self.registry.root())
    }

    /// Every registered capability whose handle starts with the 12 bits `bucket` (0..4096),
    /// ascending by handle: what a light wallet downloads instead of asking for one handle.
    pub fn registry_bucket(&self, bucket: u16) -> Vec<(z0_relation::RegistryHandle, RegistryEntry)> {
        let mut out: Vec<_> = self
            .registry
            .iter()
            .filter(|(h, _)| (u16::from(h[0]) << 4 | u16::from(h[1] >> 4)) == bucket)
            .map(|(h, e)| (*h, e.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The statement form this chain takes and the attachment rules, for one payment of a
    /// block at `height`, staged on top of what `stage` holds of that block.
    fn stage_attachment(&self, tx: &PaymentTx, statement: &PaymentStatement, height: u64, stage: &mut registry::RegistryStage) -> Result<(), PaymentReject> {
        let attachments = self.note_version == z0_relation::TAGGED_NOTE_VERSION;
        if statement.attachment.is_some() != attachments {
            return Err(PaymentReject::StatementVersion);
        }
        if let Some(attachment) = statement.attachment.as_deref().filter(|a| !a.is_empty()) {
            let commitments: Vec<Digest64> = statement.outputs.iter().map(|o| o.commitment).collect();
            let payment = registry::AttachedPayment {
                id: payment_id(tx),
                creation_version: statement.protocol_version,
                fee: statement.native_fee.atomic(),
                outputs: &commitments,
            };
            self.registry
                .stage(self.registry_params.as_ref(), attachments, self.params.chain_id, height, attachment, &payment, stage)
                .map_err(PaymentReject::Registration)?;
        }
        Ok(())
    }

    /// Whether `tx` (whose parsed statement is `statement`) passes the statement form and
    /// attachment rules as the only payment of a block at `height` on the active branch.
    /// Returns the handles it registers. For a mempool: a block built from payments that pass
    /// this, register distinct handles and stay within `RegistryParams::max_per_block` passes
    /// the same rules in `accept_block`.
    pub fn check_attachment(&self, tx: &PaymentTx, statement: &PaymentStatement, height: u64) -> Result<Vec<z0_relation::RegistryHandle>, PaymentReject> {
        let mut stage = registry::RegistryStage::default();
        self.stage_attachment(tx, statement, height, &mut stage)?;
        Ok(stage.handles())
    }

    /// The fees a block of these transactions pays its miner: [`block_fees`] less the
    /// registration burns of the payments' attachments (that part of a fee is destroyed). For
    /// building a template's miner note; the ledger's staging computes the same figure.
    pub fn miner_fees(&self, payments: &[PaymentTx], stake: &[stake::StakeTx]) -> u64 {
        let fees = block_fees(payments, stake);
        let Some(rules) = &self.registry_params else { return fees };
        let mut registrations = 0u64;
        for tx in payments {
            let Ok(s) = PaymentStatement::from_bytes(&tx.statement) else { continue };
            let Some(a) = s.attachment.as_deref().filter(|a| !a.is_empty()) else { continue };
            if let Ok(a) = z0_relation::PaymentAttachment::from_bytes(a, self.params.chain_id) {
                registrations += a.registration_handles().len() as u64;
            }
        }
        fees.saturating_sub(registrations.saturating_mul(rules.burn))
    }

    /// Every burn on the active branch, oldest first. The amounts add up to the burned total.
    pub fn burns(&self) -> &[BurnRecord] {
        self.registry.burns()
    }

    /// Cumulative atoms burned on the active branch (burn outputs and registration burns).
    pub fn total_burned(&self) -> u64 {
        self.epoch_supply().cumulative_burned().atomic()
    }

    /// Use `verifier` for stake transactions (the default, [`NoStakeVerifier`], refuses them).
    /// Only before the first block is stored: the verifier is part of the validation rules a
    /// replay must reproduce.
    pub fn set_stake_verifier(&mut self, verifier: Box<dyn StakeProofVerifier>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::StakeVerifierLocked);
        }
        self.stake_verifier = verifier;
        Ok(())
    }

    /// Replace the payment suite registry (AG-1). Only before the first block is stored: the
    /// registry is part of the validation rules a replay must reproduce. `(protocol_version,
    /// suite)` pairs must be unique and windows nonempty.
    pub fn set_payment_suites(&mut self, suites: Vec<PaymentSuite>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::PaymentSuitesLocked);
        }
        for (i, a) in suites.iter().enumerate() {
            if a.sunset_height.is_some_and(|s| s <= a.activation_height) {
                return Err(LedgerError::InvalidPaymentSuites(format!("suite {}: empty window", a.suite)));
            }
            if suites[..i].iter().any(|b| b.suite == a.suite && b.protocol_version == a.protocol_version) {
                return Err(LedgerError::InvalidPaymentSuites(format!("suite {} registered twice", a.suite)));
            }
        }
        self.suites = suites;
        Ok(())
    }

    /// The verifier of `(protocol_version, suite)` at block height `height`, if registered and
    /// active.
    pub fn payment_verifier(&self, protocol_version: u32, suite: u16, height: u64) -> Option<&dyn PaymentProofVerifier> {
        self.suites
            .iter()
            .find(|s| s.suite == suite && s.protocol_version == protocol_version && s.active_at(height))
            .map(|s| s.verifier.as_ref())
    }

    /// Registered suites: `(suite, protocol_version, activation, sunset)`.
    pub fn payment_suites(&self) -> Vec<(u16, u32, u64, Option<u64>)> {
        self.suites.iter().map(|s| (s.suite, s.protocol_version, s.activation_height, s.sunset_height)).collect()
    }

    /// Register stake proof suites >= 2 (AG-1). Only before the first block is stored: the
    /// registry is part of the validation rules a replay must reproduce. `(protocol_version,
    /// suite)` pairs must be unique, ids >= 2 and windows nonempty.
    pub fn set_stake_suites(&mut self, suites: Vec<StakeSuite>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::StakeSuitesLocked);
        }
        for (i, a) in suites.iter().enumerate() {
            if a.suite == DEFAULT_STAKE_PROOF_SUITE || a.suite == 0 {
                return Err(LedgerError::InvalidStakeSuites(format!("suite {}: ids below 2 are reserved (1 = the stake verifier)", a.suite)));
            }
            if a.sunset_height.is_some_and(|s| s <= a.activation_height) {
                return Err(LedgerError::InvalidStakeSuites(format!("suite {}: empty window", a.suite)));
            }
            if suites[..i].iter().any(|b| b.suite == a.suite && b.protocol_version == a.protocol_version) {
                return Err(LedgerError::InvalidStakeSuites(format!("suite {} registered twice", a.suite)));
            }
        }
        self.stake_suites = suites;
        Ok(())
    }

    /// Registered stake suites >= 2: `(suite, protocol_version, activation, sunset)`.
    pub fn stake_suites(&self) -> Vec<(u16, u32, u64, Option<u64>)> {
        self.stake_suites.iter().map(|s| (s.suite, s.protocol_version, s.activation_height, s.sunset_height)).collect()
    }

    /// Whether stake suite `suite` is accepted in a block at `height` (suite 1: always).
    pub fn stake_suite_active(&self, suite: u16, height: u64) -> bool {
        self.stake_verifier_for(suite, height).is_ok()
    }

    /// Whether stake transactions can be accepted at all: a suite-1 verifier other than
    /// `NoStakeVerifier`, or any stake suite >= 2.
    pub fn stake_enabled(&self) -> bool {
        self.stake_verifier.enabled() || !self.stake_suites.is_empty()
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    pub fn tip_height(&self) -> u64 {
        (self.chain.len() - 1) as u64
    }

    pub fn tip_id(&self) -> BlockId {
        self.chain[self.chain.len() - 1].id
    }

    pub fn genesis_id(&self) -> BlockId {
        self.chain[0].id
    }

    /// The genesis body: empty on the dev rule, the premine note under emission v2.
    pub fn genesis_body(&self) -> &BlockBody {
        &self.blocks.get(&self.chain[0].id).expect("genesis is always stored").body
    }

    /// The emission profile of this chain (`z0_core::EmissionParams::dev()` unless
    /// [`Self::set_genesis_emission`] chose another).
    pub fn emission(&self) -> &'static EmissionParams {
        self.chain[0].supply.params()
    }

    /// Emission v2 from genesis (`z0_core::EmissionParams::is_v2`): the supply follows
    /// `emission` (premine, founders' reward, its epoch length), and the genesis block carries
    /// the premine notes `outputs` / `openings`, which the reward policy checks at height 0
    /// against the genesis budget (`issuance::EmissionIssuance`). The notes enter the note and
    /// origin trees at height 0 as **ordinary** origins: the premine is unlocked,
    /// spendable and bondable at once with no reward maturity. The genesis
    /// id changes because it binds the notes; the new id is returned.
    ///
    /// Only on a fresh ledger. A ledger that never calls this keeps the exact dev genesis.
    pub fn set_genesis_emission(
        &mut self,
        emission: &'static EmissionParams,
        outputs: Vec<Digest64>,
        openings: Vec<Vec<u8>>,
    ) -> Result<BlockId, LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 || self.chain[0].note_count != 0 {
            return Err(LedgerError::Rewards("the genesis emission is set once, on a fresh ledger".into()));
        }
        if outputs.len() > MAX_BLOCK_REWARD_OUTPUTS || openings.iter().any(|o| o.len() > issuance::MAX_REWARD_OPENING_BYTES) {
            return Err(LedgerError::BlockLimits);
        }
        // Finality rules set earlier must fit this profile's staking epoch.
        if let Some(f) = &self.finality_params {
            f.validate_for(emission.staking_epoch_blocks).map_err(LedgerError::InvalidFinality)?;
        }
        let old = self.chain[0].id;
        let header_commitment = self.genesis_body().header_commitment;
        let mut supply = EpochSupplyState::genesis_for(emission);
        let issue = supply.issue_block(0, Amount::ZERO).map_err(|e| LedgerError::Rewards(format!("genesis supply: {e:?}")))?;
        let full = self.expand_reward_openings(&openings)?;
        self.check_reward_note_versions(&full)?;
        let issued = self
            .rewards
            .check_budget(0, 0, &issue.budget(), &header_commitment, &outputs, &full)
            .map_err(LedgerError::Rewards)?;
        if issued != issue.actual_issued().atomic() {
            return Err(LedgerError::Rewards(format!("genesis must issue {} atoms, the policy reports {issued}", issue.actual_issued().atomic())));
        }
        let mut fresh: HashSet<Digest64> = HashSet::with_capacity(outputs.len());
        for c in &outputs {
            if !fresh.insert(*c) {
                return Err(LedgerError::DuplicateCommitment(*c));
            }
        }
        let mut notes = self.notes.clone();
        let mut origins = self.origins.clone();
        notes.append_batch(&outputs).map_err(|_| LedgerError::Capacity)?;
        let records: Vec<OriginRecord> = outputs
            .iter()
            .map(|c| {
                OriginRecord::new(
                    self.params.chain_id,
                    *c,
                    self.note_version,
                    self.params.protocol_version,
                    self.params.validation_tag,
                    0,
                    // Unlocked premine: no reward maturity.
                    OriginKindClaim::Ordinary,
                )
            })
            .collect();
        origins.append_batch(&records).map_err(|_| LedgerError::Capacity)?;
        let body = BlockBody { header_commitment, reward_outputs: outputs, payments: vec![], reward_openings: openings };
        let id = block_id(&NO_PARENT, 0, &body);
        let entry = &mut self.chain[0];
        entry.id = id;
        entry.note_root = notes.snapshot().root();
        entry.note_count = notes.snapshot().leaf_count();
        entry.origin_root = origins.snapshot().root();
        entry.origin_count = origins.snapshot().leaf_count();
        entry.supply = supply;
        self.blocks.remove(&old);
        self.blocks.insert(id, StoredBlock { parent: NO_PARENT, height: 0, body, stake: vec![] });
        self.notes = notes;
        self.origins = origins;
        self.commitments.extend(fresh);
        Ok(id)
    }

    pub fn finalized_height(&self) -> u64 {
        self.finalized
    }

    pub fn block_at(&self, height: u64) -> Option<BlockId> {
        self.chain.get(height as usize).map(|e| e.id)
    }

    pub fn is_spent(&self, nullifier: &Digest64) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Note-tree root after the active block at `height` (a candidate anchor).
    pub fn note_root_at(&self, height: u64) -> Option<Digest64> {
        self.chain.get(height as usize).map(|e| e.note_root)
    }

    pub fn note_count(&self) -> u64 {
        self.notes.snapshot().leaf_count()
    }

    /// Whether `commitment` is already a note-tree leaf on the active branch. A block creating it
    /// again is refused (`LedgerError::DuplicateCommitment`); mempools and template builders can
    /// use this to drop such transactions early.
    pub fn has_commitment(&self, commitment: &Digest64) -> bool {
        self.commitments.contains(commitment)
    }

    /// Origin snapshot (count, root) after the active block at `height`.
    pub fn origin_snapshot_at(&self, height: u64) -> Option<(u64, Digest64)> {
        self.chain.get(height as usize).map(|e| (e.origin_count, e.origin_root))
    }

    /// Anchor eligibility for a payment whose parent is `parent_height` on the active branch
    /// and whose reference height is the parent itself.
    pub fn is_eligible_anchor(&self, anchor: &Digest64, parent_height: u64) -> bool {
        self.is_eligible_anchor_at(anchor, parent_height, parent_height)
    }

    /// Anchor eligibility for a payment with reference height `reference_height` included on top
    /// of `parent_height`: the note root at some h' <= min(reference height,
    /// `branch_final_height(parent_height)`), within `anchor_window` of the parent.
    ///
    /// Consensus rule: the bound is a function of the block's own ancestry, never of the node's
    /// `finalized_height`, which depends on the branches a node happened to see.
    pub fn is_eligible_anchor_at(&self, anchor: &Digest64, parent_height: u64, reference_height: u64) -> bool {
        if parent_height > self.tip_height() || reference_height > parent_height {
            return false;
        }
        let low = parent_height.saturating_sub(self.params.anchor_window);
        let high = self.branch_final_height(parent_height).min(reference_height);
        low <= high && (low..=high).any(|h| self.chain[h as usize].note_root == *anchor)
    }

    /// Final height of the active branch as seen by a block on top of `parent_height`:
    /// `max(parent_height - finality_depth, checkpoint-final height)`, both taken from the
    /// branch itself. Without a depth rule the first term is 0. Every node that holds the same
    /// ancestry computes the same value, whatever it finalized locally.
    ///
    /// Exact for `parent_height == tip_height()` (every block validation). For a lower parent
    /// the checkpoint term is the tip branch's, clipped to the parent.
    pub fn branch_final_height(&self, parent_height: u64) -> u64 {
        let by_depth = self.finality_depth.map_or(0, |d| parent_height.saturating_sub(d));
        let by_votes = self.checkpoint_final_height().unwrap_or(0).min(parent_height);
        by_depth.max(by_votes)
    }

    /// Consensus depth rule for anchor finality (network.json `finality_depth`). Only before the
    /// first block: it decides which blocks are valid, so a replay must use the same value.
    pub fn set_finality_depth(&mut self, depth: Option<u64>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        self.finality_depth = depth;
        Ok(())
    }

    pub fn finality_depth(&self) -> Option<u64> {
        self.finality_depth
    }

    /// Whether `reference_height` is usable by a payment included on top of `parent_height`.
    pub fn reference_in_window(&self, parent_height: u64, reference_height: u64) -> bool {
        reference_height <= parent_height && parent_height - reference_height <= self.params.payment_window
    }

    /// The context a payment with reference height `reference_height` is proven against: origin
    /// snapshot recorded at that height on the active branch. `None` above the tip.
    pub fn context_at(&self, anchor: Digest64, reference_height: u64) -> Option<TransportContext> {
        let entry = self.chain.get(reference_height as usize)?;
        Some(TransportContext {
            chain_id: self.params.chain_id,
            protocol_version: self.params.protocol_version,
            validation_tag: self.params.validation_tag,
            anchor,
            origin_count: entry.origin_count,
            origin_root: entry.origin_root,
            parent_height: reference_height,
        })
    }

    /// The context for a payment proven now (reference height = current tip).
    pub fn expected_context(&self, anchor: Digest64) -> TransportContext {
        self.context_at(anchor, self.tip_height()).expect("tip exists")
    }

    pub fn total_fees(&self) -> u128 {
        self.chain[self.chain.len() - 1].fees
    }

    /// Cumulative native issuance (atoms) on the active branch through the tip.
    pub fn total_issued(&self) -> u64 {
        self.chain[self.chain.len() - 1].issued()
    }

    /// Cumulative native issuance (atoms) through the active block at `height`.
    pub fn issued_at(&self, height: u64) -> Option<u64> {
        self.chain.get(height as usize).map(|e| e.issued())
    }

    /// Epoch-model supply state after the active block at `height`.
    pub fn epoch_supply_at(&self, height: u64) -> Option<EpochSupplyState> {
        self.chain.get(height as usize).map(|e| e.supply)
    }

    /// Epoch-model supply state at the tip.
    pub fn epoch_supply(&self) -> EpochSupplyState {
        self.chain[self.chain.len() - 1].supply
    }

    /// The budget of the next block (height tip + 1) under the epoch model: what a template
    /// pays (`SplitIssuance::rewards_for_budget`).
    pub fn next_block_budget(&self) -> Result<BlockBudget, String> {
        let height = self.tip_height() + 1;
        self.epoch_supply().block_budget(height).map_err(|e| format!("{e:?}"))
    }

    /// Test-only: pretend genesis already issued `issued` atoms, to exercise the cap without
    /// mining ~84M blocks. Only valid on a fresh ledger.
    #[cfg(test)]
    pub(crate) fn set_genesis_issued_for_test(&mut self, issued: u64) {
        assert_eq!(self.chain.len(), 1, "fresh ledger only");
        self.chain[0].supply = EpochSupplyState::new(Amount::from_atomic(issued), Amount::ZERO, 0, &[]).expect("issued <= cap");
    }

    /// Digest of the complete active state; equal digests mean equal state on any node.
    /// Version 4 until the finality rules apply to the tip, then version 5: the v4 digest bound
    /// with the finality rules and state (`finality`). A ledger without finality, or below the
    /// activation height, has exactly the digest it had before finality existed.
    pub fn state_digest(&self) -> Digest64 {
        let v4 = self.state_digest_v4();
        let v5 = match self.finality_digest() {
            None => v4,
            Some(f) => hash(b"z0.ledger.state.v5", &[&v4, &f]),
        };
        // Version 6 on a chain with note version 3 or a registry: the digest so far bound with
        // those rules, the registry tree and the burned total. Any other ledger keeps exactly
        // the digest it had before these existed.
        let v6 = if self.note_version == RECIPIENT_NOTE_VERSION && self.registry_params.is_none() {
            v5
        } else {
            self.state_digest_v6(&v5)
        };
        // Version 7 on a chain with a governance key set: bound with the registry updates.
        match &self.governance {
            None => v6,
            Some((params, _)) => hash(b"z0.ledger.state.v7", &[&v6, &self.gov.digest(params)]),
        }
    }

    fn state_digest_v6(&self, v5: &Digest64) -> Digest64 {
        // Stake statement v3 (open-ended bonds, note version 3): the unbond requests (their
        // running digest binds the ended set of every epoch) and the exited tags.
        let mut ended = Vec::new();
        if self.stake_params().open_bonds() {
            let mut exited: Vec<&Digest64> = self.stake.exited.iter().collect();
            exited.sort_unstable();
            let exited: Vec<u8> = exited.into_iter().flatten().copied().collect();
            ended.extend_from_slice(&(self.stake.unbonds.len() as u64).to_be_bytes());
            ended.extend_from_slice(&self.stake.unbond_digest());
            ended.extend_from_slice(&hash(b"z0.ledger.exited-tags.v1", &[&exited]));
        }
        let (note_version, registry, root, len, burned) = (
            self.note_version.to_be_bytes(),
            self.registry_params.map(|p| p.encode()).unwrap_or_default(),
            self.registry.root(),
            self.registry.len().to_be_bytes(),
            self.total_burned().to_be_bytes(),
        );
        let mut fields: Vec<&[u8]> = vec![v5, &note_version, &registry, &root, &len, &burned];
        // only with open-ended bonds: every other v6 ledger keeps its digest
        if !ended.is_empty() {
            fields.push(&ended);
        }
        hash(b"z0.ledger.state.v6", &fields)
    }

    fn state_digest_v4(&self) -> Digest64 {
        let tip = &self.chain[self.chain.len() - 1];
        let mut open = Vec::new();
        for e in tip.supply.open_epochs() {
            open.extend_from_slice(&e.epoch().to_be_bytes());
            open.extend_from_slice(&e.budget().atomic().to_be_bytes());
            open.extend_from_slice(&e.claimed().atomic().to_be_bytes());
        }
        hash(
            b"z0.ledger.state.v4",
            &[
                &self.params.chain_id,
                &self.params.protocol_version.to_be_bytes(),
                &self.params.validation_tag,
                &self.params.anchor_window.to_be_bytes(),
                &self.params.payment_window.to_be_bytes(),
                &self.tip_height().to_be_bytes(),
                &tip.id,
                &tip.note_root,
                &tip.note_count.to_be_bytes(),
                &tip.origin_root,
                &tip.origin_count.to_be_bytes(),
                &tip.nullifier_acc,
                &(self.nullifiers.len() as u64).to_be_bytes(),
                &tip.fees.to_be_bytes(),
                &tip.issued().to_be_bytes(),
                &self.finalized.to_be_bytes(),
                // v4: staking (epoch counters, registry, vote nullifiers, slashes).
                &tip.supply.current_epoch().to_be_bytes(),
                &open,
                &tip.stake_acc,
                &(self.stake.bonds.len() as u64).to_be_bytes(),
                &(self.stake.votes.len() as u64).to_be_bytes(),
                &(self.stake.slashes.len() as u64).to_be_bytes(),
            ],
        )
    }

    /// Store a block. If it extends the tip it is validated and connected immediately.
    pub fn accept_block(&mut self, parent: BlockId, body: BlockBody) -> Result<(BlockId, Accepted), LedgerError> {
        self.accept_block_full(parent, body, vec![])
    }

    /// As `accept_block`, with a stake section (`stake`, block order).
    pub fn accept_block_full(&mut self, parent: BlockId, body: BlockBody, stake: Vec<StakeTx>) -> Result<(BlockId, Accepted), LedgerError> {
        if !stake::within_block_limits(&stake) {
            return Err(LedgerError::BlockLimits);
        }
        if body.payments.len() > MAX_BLOCK_PAYMENTS
            || body.reward_outputs.len() > MAX_BLOCK_REWARD_OUTPUTS
            || body.reward_openings.len() > MAX_BLOCK_REWARD_OUTPUTS
            || body.reward_openings.iter().any(|o| o.len() > issuance::MAX_REWARD_OPENING_BYTES)
        {
            return Err(LedgerError::BlockLimits);
        }
        if self.limits.max_block_bytes.is_some() && !self.limits.block_fits(encode_block_body(&body, &stake).len()) {
            return Err(LedgerError::BlockLimits);
        }
        if self.invalid.contains(&parent) {
            return Err(LedgerError::KnownInvalid);
        }
        let parent_height = self.blocks.get(&parent).ok_or(LedgerError::UnknownParent)?.height;
        let height = parent_height.checked_add(1).ok_or(LedgerError::HeightExhausted)?;
        if height <= self.finalized {
            return Err(LedgerError::AtOrBelowFinalized);
        }
        let id = block_id_full(&parent, height, &body, &stake);
        if self.invalid.contains(&id) {
            return Err(LedgerError::KnownInvalid);
        }
        if self.blocks.contains_key(&id) {
            return Err(LedgerError::DuplicateBlock);
        }
        self.blocks.insert(id, StoredBlock { parent, height, body, stake });
        if parent != self.tip_id() {
            return Ok((id, Accepted::StoredSideBranch));
        }
        if let Err(error) = self.connect(id) {
            self.blocks.remove(&id);
            if error.is_block_fault() {
                self.invalid.insert(id);
            }
            return Err(error);
        }
        Ok((id, Accepted::Connected))
    }

    /// Operator tool: forget that block `id` was refused, so it is validated again
    /// when it is offered next. Returns whether it was marked. Validity rules are deterministic,
    /// so this matters only after a bug or a rule change; it never makes an invalid block valid.
    pub fn reconsider_block(&mut self, id: &BlockId) -> bool {
        self.invalid.remove(id)
    }

    /// As [`Self::reconsider_block`] for every marked block. Returns how many were marked.
    pub fn reconsider_all(&mut self) -> usize {
        let n = self.invalid.len();
        self.invalid.clear();
        n
    }

    /// Block ids this ledger refuses without validating them again.
    pub fn invalid_blocks(&self) -> Vec<BlockId> {
        self.invalid.iter().copied().collect()
    }

    /// Make `target` (a known block) the tip. Fails without any state change if the fork point
    /// is below the finalized height or any block on the new branch is invalid.
    pub fn reorganize_to(&mut self, target: BlockId) -> Result<(), LedgerError> {
        if self.invalid.contains(&target) {
            return Err(LedgerError::KnownInvalid);
        }
        let mut path = Vec::new();
        let mut cursor = target;
        let fork = loop {
            let block = self.blocks.get(&cursor).ok_or(LedgerError::UnknownBlock)?;
            if self.chain.get(block.height as usize).map(|e| e.id) == Some(cursor) {
                break block.height;
            }
            if self.invalid.contains(&cursor) {
                return Err(LedgerError::KnownInvalid);
            }
            path.push(cursor);
            cursor = block.parent;
        };
        if fork < self.finalized {
            return Err(LedgerError::AtOrBelowFinalized);
        }
        let old: Vec<BlockId> = self.chain[(fork as usize + 1)..].iter().map(|e| e.id).collect();
        while self.tip_height() > fork {
            self.disconnect_tip()?;
        }
        for id in path.iter().rev() {
            if let Err(error) = self.connect(*id) {
                if error.is_block_fault() {
                    self.invalid.insert(*id);
                }
                while self.tip_height() > fork {
                    self.disconnect_tip()?;
                }
                for previous in &old {
                    self.connect(*previous).map_err(|_| LedgerError::Internal("previous branch failed to reconnect"))?;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Mark the active block at `height` final. Undo data and competing blocks at or below it are
    /// dropped; nothing at or below it can be disconnected afterwards.
    pub fn finalize(&mut self, height: u64) -> Result<(), LedgerError> {
        if height < self.finalized || height > self.tip_height() {
            return Err(LedgerError::FinalizeOutOfRange);
        }
        let drop = (height - self.finalized) as usize;
        self.undo.drain(..drop);
        self.finalized = height;
        let chain = &self.chain;
        self.blocks.retain(|id, b| b.height > height || chain.get(b.height as usize).map(|e| &e.id) == Some(id));
        self.prune_finality(height);
        Ok(())
    }

    fn disconnect_tip(&mut self) -> Result<(), LedgerError> {
        if self.tip_height() <= self.finalized {
            return Err(LedgerError::AtOrBelowFinalized);
        }
        let undo = self.undo.pop().ok_or(LedgerError::Internal("missing undo record"))?;
        self.notes = undo.notes;
        self.origins = undo.origins;
        for n in &undo.nullifiers {
            self.nullifiers.remove(n);
        }
        for c in &undo.created {
            self.commitments.remove(c);
        }
        self.stake.revert(undo.stake);
        self.fin.revert(undo.finality);
        self.registry.revert(undo.registry);
        self.gov.revert(undo.governance);
        self.chain.pop();
        Ok(())
    }

    /// Validate block `id` against the current tip (its parent) and apply it atomically.
    fn connect(&mut self, id: BlockId) -> Result<(), LedgerError> {
        let block = self.blocks.remove(&id).ok_or(LedgerError::UnknownBlock)?;
        let result = self.connect_body(id, &block);
        self.blocks.insert(id, block);
        result
    }

    fn connect_body(&mut self, id: BlockId, block: &StoredBlock) -> Result<(), LedgerError> {
        if block.parent != self.tip_id() || block.height != self.tip_height() + 1 {
            return Err(LedgerError::Internal("connect requires the parent to be the tip"));
        }
        let body = &block.body;
        let height = block.height;
        let parent_height = self.tip_height();
        let issued_before = self.total_issued();
        // Epoch model (staking P3/P4): roll into the block's epoch (expiring closed claim windows),
        // clip the subsidy to the capacity left after the open staking budgets, add this block's
        // staking share to B_e. The coinbase never pays staking.
        let mut rolled = self.epoch_supply();
        let epoch_issue = rolled.issue_block(height, Amount::ZERO).map_err(|e| LedgerError::Rewards(format!("epoch supply: {e:?}")))?;
        // The registry here is the parent's: a miner is named by a handle registered before
        // this block.
        let reward_openings = self.expand_reward_openings(&body.reward_openings)?;
        self.check_reward_note_versions(&reward_openings)?;
        let block_issued = self
            .rewards
            .check_budget(height, issued_before, &epoch_issue.budget(), &body.header_commitment, &body.reward_outputs, &reward_openings)
            .map_err(LedgerError::Rewards)?;
        // The ledger enforces the cap itself, whatever the policy reports: issued + reserved
        // staking budgets <= ISSUANCE_CAP (EpochSupplyState::new refuses otherwise).
        let open: Vec<_> = rolled.open_epochs().collect();
        let supply = issued_before
            .checked_add(block_issued)
            .filter(|total| *total <= z0_core::ISSUANCE_CAP_ATOMIC)
            .and_then(|total| EpochSupplyState::new_for(rolled.params(), Amount::from_atomic(total), rolled.cumulative_burned(), rolled.current_epoch(), &open).ok())
            .ok_or_else(|| LedgerError::Rewards("block issuance exceeds the issuance cap".into()))?;

        // Stage everything against the parent state; nothing is published until all checks pass.
        let mut staged_nullifiers: Vec<Digest64> = Vec::new();
        let mut seen: HashSet<Digest64> = HashSet::new();
        let mut outputs: Vec<(Digest64, u32)> = Vec::new();
        let mut fees: u128 = 0;
        let mut registrations = registry::RegistryStage::default();
        for (index, tx) in body.payments.iter().enumerate() {
            let reject = |reason| LedgerError::Payment { index, reason };
            if tx.statement.len() > MAX_STATEMENT_BYTES {
                return Err(reject(PaymentReject::StatementTooLarge));
            }
            if tx.proof.len() > self.limits.payment_proof_limit(tx.proof_suite) {
                return Err(reject(PaymentReject::ProofTooLarge));
            }
            let statement = PaymentStatement::from_bytes(&tx.statement).map_err(|_| reject(PaymentReject::StatementDecode))?;
            let canonical = statement.canonical_bytes().map_err(|_| reject(PaymentReject::StatementDecode))?;
            if canonical != tx.statement {
                return Err(reject(PaymentReject::NotCanonical));
            }
            if statement.chain_id != self.params.chain_id
                || statement.protocol_version != self.params.protocol_version
                || statement.validation_tag != self.params.validation_tag
            {
                return Err(reject(PaymentReject::WrongChain));
            }
            self.stage_attachment(tx, &statement, height, &mut registrations).map_err(reject)?;
            for n in &statement.input_nullifiers {
                if self.nullifiers.contains(n) {
                    return Err(reject(PaymentReject::NullifierSpent));
                }
                if !seen.insert(*n) {
                    return Err(reject(PaymentReject::NullifierRepeated));
                }
            }
            if !self.reference_in_window(parent_height, tx.reference_height) {
                return Err(reject(PaymentReject::ReferenceOutOfWindow));
            }
            if !self.is_eligible_anchor_at(&statement.anchor, parent_height, tx.reference_height) {
                return Err(reject(PaymentReject::AnchorNotEligible));
            }
            let context = self
                .context_at(statement.anchor, tx.reference_height)
                .ok_or(LedgerError::Internal("reference height above parent"))?;
            let fact = proof_fact_suite(&tx.statement, &tx.proof, &context, tx.proof_suite);
            let known = self.proof_facts.contains(&fact);
            let verifier = self
                .payment_verifier(statement.protocol_version, tx.proof_suite, height)
                .ok_or_else(|| reject(PaymentReject::UnknownProofSuite))?;
            if !known {
                verifier.verify(&tx.statement, &tx.proof, &context).map_err(|e| reject(PaymentReject::Proof(e)))?;
                self.proof_facts.insert(fact);
            }
            fees += u128::from(statement.native_fee.atomic());
            staged_nullifiers.extend_from_slice(&statement.input_nullifiers);
            outputs.extend(statement.outputs.iter().map(|o| (o.commitment, statement.protocol_version)));
        }

        // Stake section, in order, against the parent state plus everything staged before it.
        let mut stage = stake::StakeStage::new(supply);
        for (index, tx) in block.stake.iter().enumerate() {
            self.stage_stake_tx(height, tx, &mut stage, &mut seen).map_err(|reason| LedgerError::Stake { index, reason })?;
        }
        staged_nullifiers.extend_from_slice(&stage.nullifiers);
        fees = fees.checked_add(stage.fees).ok_or(LedgerError::Capacity)?;
        // Registration burns are part of the payments' fees and are destroyed: they leave the
        // supply and do not reach the miner.
        // Burn outputs were never fees; they leave the supply the same way.
        let burned = registrations.burned().ok_or(LedgerError::Capacity)?;
        if burned != 0 {
            fees = fees.checked_sub(u128::from(registrations.fee_burned)).ok_or(LedgerError::Internal("burn above fees"))?;
            stage.supply.burn(Amount::from_atomic(burned)).map_err(|e| LedgerError::Rewards(format!("burn: {e:?}")))?;
        }
        // Fees go to the miner: the miner note carries its share plus exactly these fees.
        let block_fees = u64::try_from(fees).map_err(|_| LedgerError::Capacity)?;
        self.rewards
            .check_fees(&epoch_issue.budget(), block_fees, &reward_openings)
            .map_err(LedgerError::Rewards)?;

        let mut notes = self.notes.clone();
        let mut origins = self.origins.clone();
        let mut created: Vec<(Digest64, u32, OriginKindClaim)> = body
            .reward_outputs
            .iter()
            .map(|c| (*c, self.params.protocol_version, OriginKindClaim::Reward))
            .collect();
        created.extend(outputs.into_iter().map(|(c, v)| (c, v, OriginKindClaim::Ordinary)));
        created.extend(stage.leaves.iter().copied());
        // Duplicate-commitment rule: no leaf may already be in the tree or repeat in the block.
        let mut fresh: HashSet<Digest64> = HashSet::with_capacity(created.len());
        for (c, _, _) in &created {
            if self.commitments.contains(c) || !fresh.insert(*c) {
                return Err(LedgerError::DuplicateCommitment(*c));
            }
        }
        for chunk in created.chunks(MAX_FRONTIER_BATCH) {
            let commitments: Vec<Digest64> = chunk.iter().map(|(c, _, _)| *c).collect();
            notes.append_batch(&commitments).map_err(|_| LedgerError::Capacity)?;
            let records: Vec<OriginRecord> = chunk
                .iter()
                .map(|(c, version, kind)| {
                    OriginRecord::new(
                        self.params.chain_id,
                        *c,
                        self.note_version,
                        *version,
                        self.params.validation_tag,
                        height,
                        *kind,
                    )
                })
                .collect();
            origins.append_batch(&records).map_err(|_| LedgerError::Capacity)?;
        }

        // Publish: one in-memory transition.
        let previous = &self.chain[self.chain.len() - 1];
        let mut acc_fields: Vec<Vec<u8>> = vec![previous.nullifier_acc.to_vec(), height.to_be_bytes().to_vec()];
        acc_fields.extend(staged_nullifiers.iter().map(|n| n.to_vec()));
        let acc_refs: Vec<&[u8]> = acc_fields.iter().map(Vec::as_slice).collect();
        let stake_acc = if block.stake.is_empty() {
            previous.stake_acc
        } else {
            let mut fields: Vec<Vec<u8>> = vec![previous.stake_acc.to_vec(), height.to_be_bytes().to_vec()];
            for tx in &block.stake {
                fields.push(vec![tx.kind as u8]);
                fields.push(Sha3_512::digest(&tx.statement).to_vec());
                fields.push(tx.reference_height.to_be_bytes().to_vec());
            }
            let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
            hash(b"z0.ledger.stake-acc.v1", &refs)
        };
        let entry = HeightEntry {
            id,
            note_root: notes.snapshot().root(),
            note_count: notes.snapshot().leaf_count(),
            origin_root: origins.snapshot().root(),
            origin_count: origins.snapshot().leaf_count(),
            nullifier_acc: hash(b"z0.ledger.nullifier-acc.v1", &acc_refs),
            fees: previous.fees.checked_add(fees).ok_or(LedgerError::Capacity)?,
            supply: stage.supply,
            stake_acc,
        };
        // The only fallible publish step (a full tree) comes first, so a failure changes nothing.
        let registry_undo = self.registry.apply(height, registrations).map_err(LedgerError::Internal)?;
        let finality_stage = std::mem::take(&mut stage.finality);
        let governance_undo = self.gov.apply(height, std::mem::take(&mut stage.governance));
        let stake_undo = self.stake.apply(stake::StakeStage { leaves: vec![], ..stage });
        let finality_undo = self.fin.apply(finality_stage);
        self.fin.set_heights(&finality_undo, height);
        let undo = Undo {
            notes: std::mem::replace(&mut self.notes, notes),
            origins: std::mem::replace(&mut self.origins, origins),
            nullifiers: staged_nullifiers.clone(),
            created: created.iter().map(|(c, _, _)| *c).collect(),
            stake: stake_undo,
            finality: finality_undo,
            registry: registry_undo,
            governance: governance_undo,
        };
        self.nullifiers.extend(staged_nullifiers);
        self.commitments.extend(fresh);
        self.undo.push(undo);
        self.chain.push(entry);
        Ok(())
    }
}

/// SHA3-512 identity of a payment (statement, proof and reference height).
pub fn payment_id(tx: &PaymentTx) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.payment-id.v2");
    h.update(Sha3_512::digest(&tx.statement));
    h.update(Sha3_512::digest(&tx.proof));
    h.update(tx.reference_height.to_be_bytes());
    // the default suite keeps the pre-suite id
    if tx.proof_suite != DEFAULT_PROOF_SUITE {
        h.update(b"suite");
        h.update(tx.proof_suite.to_be_bytes());
    }
    h.finalize().into()
}

/// Block identity: binds parent, height, consensus header commitment and every body byte (by hash).
pub fn block_id(parent: &BlockId, height: u64, body: &BlockBody) -> BlockId {
    block_id_full(parent, height, body, &[])
}

/// As `block_id`, with a stake section. A block without stake transactions has exactly the
/// `block_id` it had before staking existed; a stake section appends its own fields.
pub fn block_id_full(parent: &BlockId, height: u64, body: &BlockBody, stake: &[StakeTx]) -> BlockId {
    let mut fields: Vec<Vec<u8>> = vec![
        parent.to_vec(),
        height.to_be_bytes().to_vec(),
        body.header_commitment.to_vec(),
        (body.reward_outputs.len() as u32).to_be_bytes().to_vec(),
    ];
    fields.extend(body.reward_outputs.iter().map(|c| c.to_vec()));
    fields.push((body.payments.len() as u32).to_be_bytes().to_vec());
    for tx in &body.payments {
        fields.push(Sha3_512::digest(&tx.statement).to_vec());
        fields.push(Sha3_512::digest(&tx.proof).to_vec());
        fields.push(tx.reference_height.to_be_bytes().to_vec());
    }
    fields.push((body.reward_openings.len() as u32).to_be_bytes().to_vec());
    fields.extend(body.reward_openings.iter().map(|o| Sha3_512::digest(o).to_vec()));
    if !stake.is_empty() {
        fields.push(b"stake.v1".to_vec());
        fields.push((stake.len() as u32).to_be_bytes().to_vec());
        for tx in stake {
            fields.push(vec![tx.kind as u8]);
            fields.push(Sha3_512::digest(&tx.statement).to_vec());
            fields.push(Sha3_512::digest(&tx.proof).to_vec());
            fields.push(tx.reference_height.to_be_bytes().to_vec());
        }
    }
    // Payment suites (AG-1): only payments of a non-default suite are listed, so a block whose
    // payments are all suite 1 has exactly the id it had before suites existed.
    let suites = non_default_suites(&body.payments);
    if !suites.is_empty() {
        fields.push(b"payment-suites.v1".to_vec());
        fields.push((suites.len() as u32).to_be_bytes().to_vec());
        for (index, suite) in suites {
            fields.push(index.to_be_bytes().to_vec());
            fields.push(suite.to_be_bytes().to_vec());
        }
    }
    // Stake proof suites (AG-1): the same rule for the stake section.
    let stake_suites = stake::non_default_stake_suites(stake);
    if !stake_suites.is_empty() {
        fields.push(b"stake-suites.v1".to_vec());
        fields.push((stake_suites.len() as u32).to_be_bytes().to_vec());
        for (index, suite) in stake_suites {
            fields.push(index.to_be_bytes().to_vec());
            fields.push(suite.to_be_bytes().to_vec());
        }
    }
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    hash(b"z0.ledger.block-id.v1", &refs)
}

/// Proof-fact key including the suite (the default suite keeps the pre-suite key, so a proof
/// verified under one suite is never taken as verified under another).
fn proof_fact_suite(statement: &[u8], proof: &[u8], context: &TransportContext, suite: u16) -> Digest64 {
    let base = proof_fact(statement, proof, context);
    if suite == DEFAULT_PROOF_SUITE {
        base
    } else {
        hash(b"z0.ledger.proof-fact-suite.v1", &[&base, &suite.to_be_bytes()])
    }
}

fn proof_fact(statement: &[u8], proof: &[u8], context: &TransportContext) -> Digest64 {
    hash(
        b"z0.ledger.proof-fact.v1",
        &[
            &Sha3_512::digest(statement),
            &Sha3_512::digest(proof),
            &encode_context(context),
        ],
    )
}

/// Canonical byte encoding of a `TransportContext` (used for proof-fact keys and test verifiers).
pub fn encode_context(c: &TransportContext) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 4 + 32 + 64 + 8 + 64 + 8);
    out.extend_from_slice(&c.chain_id);
    out.extend_from_slice(&c.protocol_version.to_be_bytes());
    out.extend_from_slice(&c.validation_tag);
    out.extend_from_slice(&c.anchor);
    out.extend_from_slice(&c.origin_count.to_be_bytes());
    out.extend_from_slice(&c.origin_root);
    out.extend_from_slice(&c.parent_height.to_be_bytes());
    out
}

pub(crate) fn hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    for f in fields {
        h.update((f.len() as u64).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests;

/// Total fees (atoms) declared by these payments and stake transactions, for building a
/// template's miner note. Statements that do not decode count as zero here; the ledger's own
/// staging computes the authoritative total when the block is connected.
pub fn block_fees(payments: &[PaymentTx], stake: &[stake::StakeTx]) -> u64 {
    let mut total: u128 = 0;
    for tx in payments {
        if let Ok(s) = PaymentStatement::from_bytes(&tx.statement) {
            total += u128::from(s.native_fee.atomic());
        }
    }
    total += stake::stake_fees(stake);
    u64::try_from(total).unwrap_or(u64::MAX)
}

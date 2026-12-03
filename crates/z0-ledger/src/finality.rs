//! Staking-checkpoint finality, stage S2a (`docs/finality-design.md` section 2 and section 5).
//!
//! Off unless [`crate::Ledger::set_finality`] is called before the first block (z0d: network.json
//! `finality`). Before `activation_height - R*K` nothing here changes a block, a block id, a
//! journal record or the state digest. From there, session-key registrations (attestations with a
//! session-key duty) are accepted; their registry is not part of the v4 digest. Votes and vote
//! evidence are accepted from `activation_height`, and the state digest is v5 from there.
//!
//! # Rules
//!
//! * Slots: checkpoint `C_s` is the block at height `s*N` (`N = checkpoint_interval`). Its id is
//!   `H("z0.ledger.checkpoint.v1", chain, s, block_id(s*N), block_id((s-1)*N))`, the epoch
//!   checkpoint id extended from epochs to slots, so a vote names a branch and not a height.
//!   The activation root `C_{a/N}` (`a = activation_height`, an epoch boundary) is justified.
//! * Key period q is heights `[q*K, (q+1)*K)`, `K = key_period_blocks` (network parameter,
//!   default 60 = one hour; K divides the epoch and is a multiple of N). Its voter set is the
//!   session keys of the **registrations** for q accepted on this branch, indexed in block order.
//!   A registration is an attestation with duty `session_key_duty_id(q)` instead of the
//!   checkpoint duty: the same stake proof (bond in the epoch's snapshot, voting-key
//!   authorization, one vote nullifier per bond and duty), no claim paid. It is accepted in the
//!   R periods before q (`(q-R)*K <= h < q*K`, and the epoch's attestation window
//!   `h >= E*L + 60`, with that epoch's context), from `activation_height - R*K` on. R is
//!   `registration_lead_periods` (default one epoch of periods, at least 1 + ceil(60/K)), so a
//!   day of registrations can be proven ahead and released later by a light voter. A session
//!   key that repeats an earlier
//!   one of the same period gets no index (a copied key could otherwise reuse the owner's
//!   signatures for a second weight). A key's weight is its public denomination.
//! * Quorum: a link is supermajority when `den * sum D(distinct counted keys) >= num * W` (default
//!   2/3), with W the largest `W_elig(e)` of the epochs e whose blocks may register for the
//!   link's period: the full eligible weight, never the registered weight. Being offline (no
//!   registration, no vote) is never an offence: it only leaves weight out of the numerator.
//! * Vote message: `m = H("z0.finality.vote.v1", chain, p, s, id_s, t, id_t)`, signed with
//!   ML-DSA-87 (FIPS 204 pure mode, hedged) under the context string `z0 finality vote v1`.
//! * Kind 5 `VoteBatch` (statement = header + entries, empty proof, reference height 0), in a
//!   block at height h: the period is `t*N / K`; `t*N + d <= h <= t*N + V` and `t*N < h`;
//!   `s < t`, `s >=` the root slot; both ids are this branch's checkpoint ids; the source is
//!   justified on this branch (an earlier batch of the same block counts); every signature
//!   verifies. A key that is ejected, or that already voted this exact link on this branch, is
//!   skipped (not an error). A key whose link is a double vote (same target slot, a different
//!   link) or a surround vote (`s1 < s2 < t2 < t1`, either way) against its own links on this
//!   branch makes the block invalid.
//! * When a link `s -> t` first reaches the quorum, `t` becomes justified, and if `t = s + 1`, `s`
//!   becomes final on this branch. The ledger never finalizes by itself: the node calls
//!   `Ledger::finalize(max(final checkpoint height, tip - depth))` (design section 2.7, `hard = max`).
//!   Justification, tallies, links and ejections are per branch and revert with their blocks.
//! * Kind 6 `VoteEvidence` (statement = two signed links + the key's registration statement,
//!   proof = the registration's proof, which may be empty when the registration is on this
//!   branch): two different links of one period, signed by the registration's session key, that
//!   form a double or surround vote. Accepted from activation until `EVIDENCE_EPOCHS` epochs after
//!   the period's epoch. Effect in S2a: the key is ejected on this branch (its later votes are ignored,
//!   its weight stays in the denominator). The bond is not forfeited in S2a.
//! * State is bounded: registrations and per-key links of periods that can no longer be voted
//!   (below `(F - V)/K - 1`, F the finalized height) are pruned at `finalize`. F is local to a
//!   node, so validity never depends on it: a block at height h looks up registrations only of
//!   periods at or above `(h - 1 - V)/K - 1` (`retained_period`, never pruned since F <= h - 1).
//!   Evidence against an older registration carries the registration's proof, like one from
//!   another branch.
//! * Messages, not signature bytes, are compared everywhere: hedged ML-DSA gives two different
//!   signatures on one message, and they count once.

use std::collections::{BTreeMap, HashMap, HashSet};

use ml_dsa::{Keypair, MlDsa87, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Sha3_512};
use z0_relation::{ChainId, Digest64};
use z0_stake::AttestationStatement;
/// The session-key registration duty of a key period (re-exported for nodes and voters).
pub use z0_stake::session_key_duty_id;
use zeroize::Zeroizing;

use crate::stake::{StakeKind, StakeReject, StakeStage, StakeSummary, StakeTx, VoteRecord, ATTESTATION_START_OFFSET, EPOCH_BLOCKS};
use crate::{BlockId, LedgerError};

/// Default K: one hour of 60-second blocks. 10 minutes (K = 10) needs registrations six times
/// as often; it waits for the PQ+ZK stake suite (finality design section 3.3).
pub const DEFAULT_KEY_PERIOD_BLOCKS: u64 = 60;
/// The smallest R for K: every period must have registration blocks outside the first 60
/// blocks of an epoch, where attestations wait for the epoch checkpoint to be depth-final.
pub const fn min_registration_lead(key_period_blocks: u64) -> u64 {
    if key_period_blocks == 0 {
        return 0; // invalid K, refused by `validate`
    }
    1 + ATTESTATION_START_OFFSET.div_ceil(key_period_blocks)
}

/// The default R for K on the dev staking epoch (1440 blocks): one epoch of periods (24 for
/// K = 60), at least the minimum. A profile with another staking epoch uses
/// [`default_registration_lead_for`] with its own epoch length.
pub const fn default_registration_lead(key_period_blocks: u64) -> u64 {
    default_registration_lead_for(key_period_blocks, EPOCH_BLOCKS)
}

/// [`default_registration_lead`] for a profile's staking epoch of `epoch_blocks`.
pub const fn default_registration_lead_for(key_period_blocks: u64, epoch_blocks: u64) -> u64 {
    if key_period_blocks == 0 {
        return 0;
    }
    let day = epoch_blocks / key_period_blocks;
    let min = min_registration_lead(key_period_blocks);
    if day > min { day } else { min }
}

/// Rule set of network.json `finality.version`.
pub const FINALITY_VERSION: u32 = 1;
/// Signature suite 1: ML-DSA-87, pure mode, context [`VOTE_CONTEXT`].
pub const SIG_SUITE_ML_DSA_87: u8 = 1;
/// FIPS 204 context string of vote signatures.
pub const VOTE_CONTEXT: &[u8] = b"z0 finality vote v1";
const VOTE_DOMAIN: &[u8] = b"z0.finality.vote.v1";
const KEY_ID_DOMAIN: &[u8] = b"z0.finality.session-key.v1";
const SIG_FACT_DOMAIN: &[u8] = b"z0.ledger.vote-signature-fact.v1";
/// Encoded vote header: `sig_suite u8 | period u64 | source_slot u64 | source_id | target_slot
/// u64 | target_id` (BE).
pub const VOTE_HEADER_BYTES: usize = 1 + 8 + 8 + 64 + 8 + 64;
/// ML-DSA-87 signature.
pub const VOTE_SIGNATURE_BYTES: usize = 4627;
/// ML-DSA-87 public key.
pub const SESSION_KEY_BYTES: usize = 2592;
/// One batch entry: `key_index u32 | signature`.
pub const VOTE_ENTRY_BYTES: usize = 4 + VOTE_SIGNATURE_BYTES;
/// Raw vote bytes (kind 5 statements) per block (design section 4.1).
pub const MAX_BLOCK_VOTE_BYTES: usize = 256 * 1024;
/// Vote batches per block.
pub const MAX_BLOCK_VOTE_BATCHES: usize = 64;
/// Vote evidence transactions per block.
pub const MAX_BLOCK_VOTE_EVIDENCE: usize = 16;
/// Evidence is accepted for this many epochs after the epoch of the offence's period (U = 7, D5).
pub const EVIDENCE_EPOCHS: u64 = 7;
/// Largest kind 5 or kind 6 statement.
pub const MAX_VOTE_STATEMENT_BYTES: usize = MAX_BLOCK_VOTE_BYTES;

/// Parameters of network.json `finality` that are consensus (the node adds its own policy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalityParams {
    pub version: u32,
    /// First height at which the rules apply: an epoch boundary, a multiple of the interval.
    pub activation_height: u64,
    /// N: a checkpoint every N blocks.
    pub checkpoint_interval: u64,
    /// K: the lifetime of one session key, in blocks (a divisor of the epoch, a multiple of N).
    pub key_period_blocks: u64,
    /// R: a registration for period q is accepted in the R periods before q, so a wallet that is
    /// online once a day can pre-prove a day of registrations and hand them to a voter that only
    /// signs. `min_registration_lead() <= R <= 1440/K + min_registration_lead()`
    /// (`default_registration_lead(K)` = max(1440/K, the minimum): 24 for K = 60).
    pub registration_lead_periods: u64,
    /// d: votes for `C_t` are valid from height `t*N + d` (d >= 1).
    pub vote_delay: u64,
    /// V: votes for `C_t` are valid up to height `t*N + V`.
    pub vote_window: u64,
    /// Quorum `num/den` of `W_elig(p - 1)`.
    pub quorum_numerator: u64,
    pub quorum_denominator: u64,
    /// First height at which votes and evidence are refused again (rollback, design section 5.7).
    pub deactivation_height: Option<u64>,
}

impl FinalityParams {
    /// The design's S2a values at `activation_height`: N = 10, K = 60 (one hour), d = 1,
    /// V = 120, 2/3.
    pub fn dev(activation_height: u64) -> Self {
        Self {
            version: FINALITY_VERSION,
            activation_height,
            checkpoint_interval: 10,
            key_period_blocks: DEFAULT_KEY_PERIOD_BLOCKS,
            registration_lead_periods: default_registration_lead(DEFAULT_KEY_PERIOD_BLOCKS),
            vote_delay: 1,
            vote_window: 120,
            quorum_numerator: 2,
            quorum_denominator: 3,
            deactivation_height: None,
        }
    }

    /// [`Self::validate_for`] the dev epoch (1440 blocks).
    pub fn validate(&self) -> Result<(), String> {
        self.validate_for(EPOCH_BLOCKS)
    }

    /// Valid for a chain whose staking epoch is `epoch_blocks` (the emission profile's).
    pub fn validate_for(&self, epoch_blocks: u64) -> Result<(), String> {
        let l = epoch_blocks;
        if self.version != FINALITY_VERSION {
            return Err(format!("finality.version {} is not supported (only {FINALITY_VERSION})", self.version));
        }
        let n = self.checkpoint_interval;
        if l == 0 || n == 0 || n > l {
            return Err(format!("finality.checkpoint_interval must be 1..={l}"));
        }
        let k = self.key_period_blocks;
        if k < n || k % n != 0 || l % k != 0 {
            return Err(format!("finality.key_period_blocks must divide {l} and be a multiple of checkpoint_interval"));
        }
        let min = min_registration_lead(k);
        if self.registration_lead_periods < min || self.registration_lead_periods > l / k + min {
            return Err(format!("finality.registration_lead_periods must be {min}..={}", l / k + min));
        }
        if self.activation_height == 0 || self.activation_height % l != 0 || self.activation_height % n != 0 {
            return Err(format!("finality.activation_height must be a positive epoch boundary (a multiple of {l}) and of checkpoint_interval"));
        }
        if self.vote_delay == 0 || self.vote_delay > self.vote_window || self.vote_window > l {
            return Err(format!("finality: need 1 <= vote_delay <= vote_window <= {l}"));
        }
        let (num, den) = (self.quorum_numerator, self.quorum_denominator);
        if num == 0 || den == 0 || num >= den || num.checked_mul(2).is_none_or(|x| x <= den) {
            return Err("finality.quorum must be a fraction above 1/2 and below 1".into());
        }
        if self.deactivation_height.is_some_and(|d| d <= self.activation_height) {
            return Err("finality.deactivation_height must be above activation_height".into());
        }
        Ok(())
    }

    /// Slot of the activation root (justified by definition).
    pub fn root_slot(&self) -> u64 {
        self.activation_height / self.checkpoint_interval
    }

    pub fn slot_height(&self, slot: u64) -> Option<u64> {
        slot.checked_mul(self.checkpoint_interval)
    }

    pub fn slot_of(&self, height: u64) -> u64 {
        height / self.checkpoint_interval
    }

    /// Key period of a height.
    pub fn period_of(&self, height: u64) -> u64 {
        height / self.key_period_blocks
    }

    /// R: registrations for period q are accepted in periods q - R .. q - 1.
    pub fn registration_lead(&self) -> u64 {
        self.registration_lead_periods
    }

    /// The key period a registration in a block at `height` with duty `duty` is for, if any.
    pub fn registration_period(&self, duty: &[u8; 32], height: u64) -> Option<u64> {
        let first = self.period_of(height) + 1;
        (first..first + self.registration_lead()).find(|q| self.period_votes(*q) && z0_stake::session_key_duty_id(*q) == *duty)
    }

    /// Whether period q can carry votes (it ends after activation and starts before deactivation):
    /// only such periods accept registrations.
    pub fn period_votes(&self, q: u64) -> bool {
        let k = self.key_period_blocks;
        q.saturating_add(1).saturating_mul(k) > self.activation_height && self.deactivation_height.is_none_or(|d| q.saturating_mul(k) < d)
    }

    /// Epochs whose blocks may register for period q (dev epoch; see
    /// [`Self::registration_epochs_for`]).
    pub fn registration_epochs(&self, q: u64) -> std::ops::RangeInclusive<u64> {
        self.registration_epochs_for(q, EPOCH_BLOCKS)
    }

    /// Epochs (of `epoch_blocks` blocks) whose blocks may register for period q.
    pub fn registration_epochs_for(&self, q: u64, epoch_blocks: u64) -> std::ops::RangeInclusive<u64> {
        let k = self.key_period_blocks;
        let lo = q.saturating_sub(self.registration_lead()).saturating_mul(k);
        let hi = q.saturating_mul(k).saturating_sub(1);
        (lo / epoch_blocks).max(1)..=(hi / epoch_blocks)
    }

    /// Whether blocks at `height` may carry votes and evidence.
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.deactivation_height.is_none_or(|d| height < d)
    }

    /// `den * weight >= num * total`, with `total > 0`.
    pub fn is_quorum(&self, weight: u64, total: u64) -> bool {
        total > 0 && u128::from(self.quorum_denominator) * u128::from(weight) >= u128::from(self.quorum_numerator) * u128::from(total)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_be_bytes());
        for v in [
            self.activation_height,
            self.checkpoint_interval,
            self.key_period_blocks,
            self.registration_lead_periods,
            self.vote_delay,
            self.vote_window,
            self.quorum_numerator,
            self.quorum_denominator,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&self.deactivation_height.unwrap_or(u64::MAX).to_be_bytes());
        out
    }
}

/// Why a vote, a vote batch or vote evidence was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoteReject {
    /// No finality rules, or the block height is outside activation .. deactivation.
    NotActive,
    BadEncoding,
    UnknownSigSuite,
    /// `s >= t`, a source below the root slot, or a nonzero reference height or proof.
    BadLink,
    WrongPeriod,
    /// The block is outside `t*N + d ..= t*N + V`.
    OutsideWindow,
    /// A checkpoint id is not this branch's.
    WrongCheckpoint,
    SourceNotJustified,
    /// The key index is not in the period's voter set.
    UnknownKey,
    BadSignature,
    DoubleVote,
    SurroundVote,
    /// Pool admission only (blocks skip such entries): the key is ejected.
    KeyEjected,
    /// Pool admission only: the key already voted this link on this branch.
    AlreadyCounted,
    /// The block's vote bytes, batches or evidence exceed the per-block limits.
    BlockLimit,
    /// Evidence: the two links are not a double or surround vote of one period.
    NotAnOffence,
    /// Evidence: the registration does not decode, is for another period, or is not proven.
    BadRegistration,
    EvidenceExpired,
    AlreadyEjected,
}

/// One link `source -> target` of key period `period`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VoteLink {
    pub sig_suite: u8,
    pub period: u64,
    pub source_slot: u64,
    pub source_id: Digest64,
    pub target_slot: u64,
    pub target_id: Digest64,
}

impl VoteLink {
    pub fn to_bytes(&self) -> [u8; VOTE_HEADER_BYTES] {
        let mut out = [0u8; VOTE_HEADER_BYTES];
        out[0] = self.sig_suite;
        out[1..9].copy_from_slice(&self.period.to_be_bytes());
        out[9..17].copy_from_slice(&self.source_slot.to_be_bytes());
        out[17..81].copy_from_slice(&self.source_id);
        out[81..89].copy_from_slice(&self.target_slot.to_be_bytes());
        out[89..153].copy_from_slice(&self.target_id);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != VOTE_HEADER_BYTES {
            return None;
        }
        let u = |r: std::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().unwrap());
        Some(Self {
            sig_suite: b[0],
            period: u(1..9),
            source_slot: u(9..17),
            source_id: b[17..81].try_into().ok()?,
            target_slot: u(81..89),
            target_id: b[89..153].try_into().ok()?,
        })
    }

    /// The signed message `H("z0.finality.vote.v1", chain, p, s, id_s, t, id_t)`.
    pub fn message(&self, chain: &ChainId) -> Digest64 {
        crate::hash(
            VOTE_DOMAIN,
            &[chain, &self.period.to_be_bytes(), &self.source_slot.to_be_bytes(), &self.source_id, &self.target_slot.to_be_bytes(), &self.target_id],
        )
    }

    /// `self` surrounds `inner`: `s_self < s_inner < t_inner < t_self`.
    pub fn surrounds(&self, inner: &VoteLink) -> bool {
        self.source_slot < inner.source_slot && inner.target_slot < self.target_slot
    }
}

/// The two kinds of session-key offence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offence {
    /// Two different links with the same target slot.
    Double,
    /// One link surrounds the other.
    Surround,
}

/// Whether two links of one key form an offence (they must be of the same period).
pub fn offence(a: &VoteLink, b: &VoteLink) -> Option<Offence> {
    if a.period != b.period || a == b {
        return None;
    }
    if a.target_slot == b.target_slot {
        return Some(Offence::Double);
    }
    (a.surrounds(b) || b.surrounds(a)).then_some(Offence::Surround)
}

/// Offence between links given as slots only (the links of one key on one branch, where the
/// slot determines the checkpoint).
fn slot_offence(a: (u64, u64), b: (u64, u64)) -> Option<Offence> {
    if a == b {
        return None;
    }
    if a.1 == b.1 {
        return Some(Offence::Double);
    }
    let s = |o: (u64, u64), i: (u64, u64)| o.0 < i.0 && i.1 < o.1;
    (s(a, b) || s(b, a)).then_some(Offence::Surround)
}

/// A kind 5 statement: one link and the signatures of some keys of its period.
///
/// Encoding: `header (VOTE_HEADER_BYTES) | count u32 BE (>= 1) | (key_index u32 BE | signature)*`,
/// strictly increasing key indices. A single vote on the wire is a batch with one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteBatch {
    pub link: VoteLink,
    pub entries: Vec<(u32, Vec<u8>)>,
}

impl VoteBatch {
    pub fn single(link: VoteLink, key_index: u32, signature: Vec<u8>) -> Self {
        Self { link, entries: vec![(key_index, signature)] }
    }

    pub fn encoded_len(entries: usize) -> usize {
        VOTE_HEADER_BYTES + 4 + entries * VOTE_ENTRY_BYTES
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.entries.len()));
        out.extend_from_slice(&self.link.to_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for (i, sig) in &self.entries {
            out.extend_from_slice(&i.to_be_bytes());
            out.extend_from_slice(sig);
        }
        out
    }

    /// Strict decode: canonical, exact length, at least one entry, increasing indices.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < VOTE_HEADER_BYTES + 4 || b.len() > MAX_VOTE_STATEMENT_BYTES {
            return None;
        }
        let link = VoteLink::from_bytes(&b[..VOTE_HEADER_BYTES])?;
        let n = u32::from_be_bytes(b[VOTE_HEADER_BYTES..VOTE_HEADER_BYTES + 4].try_into().ok()?) as usize;
        if n == 0 || b.len() != Self::encoded_len(n) {
            return None;
        }
        let mut entries = Vec::with_capacity(n);
        let mut at = VOTE_HEADER_BYTES + 4;
        for _ in 0..n {
            let i = u32::from_be_bytes(b[at..at + 4].try_into().ok()?);
            if entries.last().is_some_and(|(last, _)| *last >= i) {
                return None;
            }
            entries.push((i, b[at + 4..at + VOTE_ENTRY_BYTES].to_vec()));
            at += VOTE_ENTRY_BYTES;
        }
        Some(Self { link, entries })
    }

    pub fn to_tx(&self) -> StakeTx {
        StakeTx::new(StakeKind::VoteBatch, self.to_bytes(), vec![], 0)
    }
}

/// A kind 6 statement: two links signed by one session key, and that key's registration.
///
/// Encoding: `header_1 | signature_1 | header_2 | signature_2 | registration length u32 BE |
/// registration (canonical AttestationStatement)`. The transaction's proof is the
/// registration's stake proof, or empty when the registration is on the including branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteEvidence {
    pub first: (VoteLink, Vec<u8>),
    pub second: (VoteLink, Vec<u8>),
    pub registration: Vec<u8>,
}

impl VoteEvidence {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (link, sig) in [&self.first, &self.second] {
            out.extend_from_slice(&link.to_bytes());
            out.extend_from_slice(sig);
        }
        out.extend_from_slice(&(self.registration.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.registration);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let one = VOTE_HEADER_BYTES + VOTE_SIGNATURE_BYTES;
        if b.len() < 2 * one + 4 || b.len() > MAX_VOTE_STATEMENT_BYTES {
            return None;
        }
        let part = |at: usize| -> Option<(VoteLink, Vec<u8>)> {
            Some((VoteLink::from_bytes(&b[at..at + VOTE_HEADER_BYTES])?, b[at + VOTE_HEADER_BYTES..at + one].to_vec()))
        };
        let (first, second) = (part(0)?, part(one)?);
        let n = u32::from_be_bytes(b[2 * one..2 * one + 4].try_into().ok()?) as usize;
        if b.len() != 2 * one + 4 + n {
            return None;
        }
        Some(Self { first, second, registration: b[2 * one + 4..].to_vec() })
    }

    pub fn to_tx(&self, registration_proof: Vec<u8>) -> StakeTx {
        StakeTx::new(StakeKind::VoteEvidence, self.to_bytes(), registration_proof, 0)
    }
}

/// Identity of a session public key.
pub fn key_id(public_key: &[u8]) -> Digest64 {
    crate::hash(KEY_ID_DOMAIN, &[public_key])
}

/// Signs votes with a session key (the staking daemon derives the 32-byte ML-DSA seed).
pub struct VoteSigner(SigningKey<MlDsa87>);

impl VoteSigner {
    /// The ML-DSA-87 key of `seed` (FIPS 204 KeyGen seed; the same key as
    /// `z0_crypto::AuthorizationKey::from_backup_seed` of that seed).
    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        let mut typed = Zeroizing::new(ml_dsa::Seed::default());
        typed.as_mut_slice().copy_from_slice(seed.as_slice());
        Self(SigningKey::from_seed(&typed))
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().encode().to_vec()
    }

    /// Hedged signature on `link.message(chain)`.
    pub fn sign(&self, chain: &ChainId, link: &VoteLink) -> Result<Vec<u8>, String> {
        let m = link.message(chain);
        self.0
            .expanded_key()
            .sign_randomized(&m, VOTE_CONTEXT, &mut getrandom::SysRng)
            .map(|s| s.encode().to_vec())
            .map_err(|_| "operating system entropy unavailable".to_string())
    }
}

/// Verify a vote signature (suite 1).
pub fn verify_vote(public_key: &[u8], chain: &ChainId, link: &VoteLink, signature: &[u8]) -> bool {
    if link.sig_suite != SIG_SUITE_ML_DSA_87 || public_key.len() != SESSION_KEY_BYTES || signature.len() != VOTE_SIGNATURE_BYTES {
        return false;
    }
    let Ok(encoded) = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else { return false };
    let key = VerifyingKey::<MlDsa87>::decode(&encoded);
    let Ok(sig) = Signature::<MlDsa87>::try_from(signature) else { return false };
    key.verify_with_context(&link.message(chain), VOTE_CONTEXT, &sig)
}

/// A registered session key (from an accepted attestation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub key_id: Digest64,
    pub public_key: Vec<u8>,
    pub denomination: u64,
    /// Height of the block with the registration.
    pub height: u64,
    /// The staking epoch the registration proved eligibility for.
    pub epoch: u64,
    /// The registration's vote nullifier (one per bond, epoch and key period).
    pub vote_nullifier: Digest64,
}

/// Votes counted for one link on the active branch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkTally {
    pub weight: u64,
    pub count: u64,
}

/// One voter of a period, as `Ledger::vote_keys` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteKey {
    pub index: u32,
    pub key_id: Digest64,
    pub public_key: Vec<u8>,
    pub denomination: u64,
    pub height: u64,
    pub ejected: bool,
}

/// Per-branch finality state of the active chain.
#[derive(Default)]
pub(crate) struct FinalityState {
    /// Registrations by the key period they are for, block order.
    registrations: BTreeMap<u64, Vec<Registration>>,
    /// Justified slots (the root is implicit) -> height of the block that justified them.
    justified: BTreeMap<u64, u64>,
    final_slot: Option<u64>,
    tallies: BTreeMap<(u64, u64), LinkTally>,
    /// (period, key index) -> its counted links (source slot, target slot).
    links: HashMap<(u64, u32), Vec<(u64, u64)>>,
    link_count: u64,
    /// Ejected key ids -> height of the evidence.
    ejected: BTreeMap<Digest64, u64>,
}

#[derive(Default)]
pub(crate) struct FinalityUndo {
    registrations: Vec<u64>,
    justified: Vec<u64>,
    final_slot: Option<u64>,
    tallies: Vec<((u64, u64), LinkTally)>,
    links: Vec<(u64, u32)>,
    ejected: Vec<Digest64>,
}

/// Block-local finality effects, checked against the committed state plus the stage.
#[derive(Clone, Default)]
pub(crate) struct FinalityStage {
    pub(crate) registrations: Vec<(u64, Registration)>,
    tallies: BTreeMap<(u64, u64), LinkTally>,
    links: Vec<((u64, u32), (u64, u64))>,
    justified: Vec<u64>,
    final_slot: Option<u64>,
    ejected: Vec<Digest64>,
    vote_bytes: usize,
    batches: usize,
    evidence: usize,
}

impl FinalityState {
    fn voters(&self, period: u64) -> Vec<&Registration> {
        let Some(list) = self.registrations.get(&period) else { return vec![] };
        let mut seen = HashSet::new();
        list.iter().filter(|r| seen.insert(r.key_id)).collect()
    }

    pub(crate) fn apply(&mut self, stage: FinalityStage) -> FinalityUndo {
        let mut undo = FinalityUndo { final_slot: self.final_slot, ..FinalityUndo::default() };
        for (epoch, r) in stage.registrations {
            self.registrations.entry(epoch).or_default().push(r);
            undo.registrations.push(epoch);
        }
        for (link, delta) in stage.tallies {
            let t = self.tallies.entry(link).or_default();
            t.weight += delta.weight;
            t.count += delta.count;
            undo.tallies.push((link, delta));
        }
        for (key, link) in stage.links {
            self.links.entry(key).or_default().push(link);
            self.link_count += 1;
            undo.links.push(key);
        }
        for slot in stage.justified {
            // The height is set by `set_heights` once the block's height is known.
            self.justified.insert(slot, 0);
            undo.justified.push(slot);
        }
        if let Some(f) = stage.final_slot {
            self.final_slot = Some(self.final_slot.map_or(f, |old| old.max(f)));
        }
        for k in stage.ejected {
            self.ejected.insert(k, 0);
            undo.ejected.push(k);
        }
        undo
    }

    pub(crate) fn set_heights(&mut self, undo: &FinalityUndo, height: u64) {
        for s in &undo.justified {
            self.justified.insert(*s, height);
        }
        for k in &undo.ejected {
            self.ejected.insert(*k, height);
        }
    }

    pub(crate) fn revert(&mut self, undo: FinalityUndo) {
        for epoch in undo.registrations.into_iter().rev() {
            if let Some(list) = self.registrations.get_mut(&epoch) {
                list.pop();
                if list.is_empty() {
                    self.registrations.remove(&epoch);
                }
            }
        }
        for (link, delta) in undo.tallies {
            if let Some(t) = self.tallies.get_mut(&link) {
                t.weight -= delta.weight;
                t.count -= delta.count;
                if t.count == 0 {
                    self.tallies.remove(&link);
                }
            }
        }
        for key in undo.links.into_iter().rev() {
            if let Some(list) = self.links.get_mut(&key) {
                list.pop();
                self.link_count -= 1;
                if list.is_empty() {
                    self.links.remove(&key);
                }
            }
        }
        for s in undo.justified {
            self.justified.remove(&s);
        }
        self.final_slot = undo.final_slot;
        for k in undo.ejected {
            self.ejected.remove(&k);
        }
    }

    /// Drop registrations and per-key links of periods below `period` (they can no longer be
    /// voted). Neither is in the digest, which covers only the periods around the tip.
    pub(crate) fn prune_below(&mut self, period: u64) {
        self.registrations = self.registrations.split_off(&period);
        self.links.retain(|(p, _), _| *p >= period);
    }

    /// Digest of the finality state (state digest v5).
    fn digest(&self, period: u64, lead: u64) -> Digest64 {
        let mut h = Sha3_512::new();
        h.update(b"z0.ledger.finality-state.v1");
        for (s, height) in &self.justified {
            h.update(s.to_be_bytes());
            h.update(height.to_be_bytes());
        }
        h.update([0xFF]);
        h.update(self.final_slot.unwrap_or(u64::MAX).to_be_bytes());
        for ((s, t), tally) in &self.tallies {
            for v in [*s, *t, tally.weight, tally.count] {
                h.update(v.to_be_bytes());
            }
        }
        h.update([0xFF]);
        h.update(self.link_count.to_be_bytes());
        for (k, height) in &self.ejected {
            h.update(k);
            h.update(height.to_be_bytes());
        }
        h.update([0xFF]);
        for q in period.saturating_sub(1)..=period + lead {
            h.update(q.to_be_bytes());
            for r in self.registrations.get(&q).map(Vec::as_slice).unwrap_or(&[]) {
                h.update(r.key_id);
                h.update(r.denomination.to_be_bytes());
                h.update(r.vote_nullifier);
            }
            h.update([0xFF]);
        }
        h.finalize().into()
    }
}

fn reject(r: VoteReject) -> StakeReject {
    StakeReject::Vote(r)
}

impl crate::Ledger {
    /// Turn on staking-checkpoint finality (S2a) with `params`. Only before the first block is
    /// stored: the rules are part of what a replay must reproduce.
    pub fn set_finality(&mut self, params: FinalityParams) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::FinalityLocked);
        }
        params.validate_for(self.stake_epoch_blocks()).map_err(LedgerError::InvalidFinality)?;
        self.finality_params = Some(params);
        Ok(())
    }

    pub fn finality_params(&self) -> Option<&FinalityParams> {
        self.finality_params.as_ref()
    }

    /// Whether the finality rules apply to the tip (the state digest is then v5).
    pub fn finality_active(&self) -> bool {
        self.finality_params.as_ref().is_some_and(|p| self.tip_height() >= p.activation_height)
    }

    /// Checkpoint id of slot `slot >= 1` on the active branch, once its block `slot*N` exists.
    pub fn slot_checkpoint_id(&self, slot: u64) -> Option<Digest64> {
        let p = self.finality_params.as_ref()?;
        if slot == 0 {
            return None;
        }
        let block = self.block_at(p.slot_height(slot)?)?;
        let previous = self.block_at((slot - 1) * p.checkpoint_interval)?;
        Some(crate::stake::checkpoint_id(&self.params.chain_id, slot, &block, &previous))
    }

    fn slot_justified(&self, slot: u64, stage: &FinalityStage) -> bool {
        let Some(p) = &self.finality_params else { return false };
        slot == p.root_slot() || self.fin.justified.contains_key(&slot) || stage.justified.contains(&slot)
    }

    /// Highest justified slot on the active branch (the root once the tip reaches it).
    pub fn justified_slot(&self) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        if self.tip_height() < p.activation_height {
            return None;
        }
        Some(self.fin.justified.keys().next_back().copied().unwrap_or(0).max(p.root_slot()))
    }

    /// Justified slots of the active branch with the height of the block that justified each
    /// (the root is not listed).
    pub fn justified_slots(&self) -> Vec<(u64, u64)> {
        self.fin.justified.iter().map(|(s, h)| (*s, *h)).collect()
    }

    /// The latest final checkpoint slot on the active branch.
    pub fn final_slot(&self) -> Option<u64> {
        self.fin.final_slot
    }

    /// Height of the latest final checkpoint on the active branch (`F_ckpt`).
    pub fn checkpoint_final_height(&self) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        p.slot_height(self.fin.final_slot?)
    }

    /// The voters of key period `period` on the active branch, with their indices.
    pub fn vote_keys(&self, period: u64) -> Vec<VoteKey> {
        self.fin
            .voters(period)
            .into_iter()
            .enumerate()
            .map(|(i, r)| VoteKey {
                index: i as u32,
                key_id: r.key_id,
                public_key: r.public_key.clone(),
                denomination: r.denomination,
                height: r.height,
                ejected: self.fin.ejected.contains_key(&r.key_id),
            })
            .collect()
    }

    /// Quorum denominator of key period `period`: the largest `W_elig(e)` of the (one or two)
    /// epochs whose blocks may register for it. Never the registered weight.
    pub fn vote_denominator(&self, period: u64) -> u64 {
        let Some(p) = self.finality_params.as_ref() else { return 0 };
        p.registration_epochs_for(period, self.stake_epoch_blocks()).map(|e| self.eligible_weight(e)).max().unwrap_or(0)
    }

    /// The key period of a registration with duty `duty` in a block at `height` (parent = tip).
    pub(crate) fn session_registration_period(&self, duty: &[u8; 32], height: u64) -> Option<u64> {
        self.finality_params.as_ref()?.registration_period(duty, height)
    }

    /// The key period of a carried registration (evidence, maybe of another branch): one its
    /// epoch's blocks could register for.
    pub(crate) fn carried_registration_period(&self, s: &AttestationStatement) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        let k = p.key_period_blocks;
        let l = self.stake_epoch_blocks();
        let first = s.epoch.checked_mul(l)? / k + 1;
        let last = (s.epoch + 1).checked_mul(l)?.checked_sub(1)? / k + p.registration_lead();
        (first..=last).find(|q| z0_stake::session_key_duty_id(*q) == s.duty_id)
    }

    pub(crate) fn session_nullifier_used(&self, period: u64, n: &Digest64) -> bool {
        self.fin.registrations.get(&period).is_some_and(|l| l.iter().any(|r| r.vote_nullifier == *n))
    }

    /// The registration with vote nullifier `n` on this branch, as a vote record (kind 4
    /// evidence in a block at `height`: two registrations of one bond and period for different
    /// checkpoints). Only periods every node still holds count (`retained_period`).
    pub(crate) fn session_registration_record(&self, height: u64, n: &Digest64, stage: &StakeStage) -> Option<VoteRecord> {
        let r = self
            .fin
            .registrations
            .range(self.retained_period(height)..)
            .flat_map(|(_, list)| list)
            .chain(stage.finality.registrations.iter().map(|(_, r)| r))
            .find(|r| r.vote_nullifier == *n)?;
        Some(VoteRecord { epoch: r.epoch, denomination: r.denomination, checkpoint_id: [0; 64], claim_amount: 0, claim_commitment: [0; 64], height: r.height })
    }

    /// Lowest key period whose registrations and links a block at `height` may look up on its
    /// branch. `finalize(F)` prunes periods below `prune_period(F)` on this node only, and F is at
    /// most the parent `height - 1` of any block a node can still connect, so with this bound
    /// (the same formula at the parent) a lookup never depends on how far a node finalized.
    /// Older registrations are proven by the carried registration proof, as from another branch.
    pub(crate) fn retained_period(&self, height: u64) -> u64 {
        self.prune_period(height.saturating_sub(1))
    }

    fn prune_period(&self, finalized: u64) -> u64 {
        match self.finality_params.as_ref() {
            Some(p) => p.period_of(finalized.saturating_sub(p.vote_window)).saturating_sub(1),
            None => 0,
        }
    }

    /// Bound the finality state after `finalize(height)`.
    pub(crate) fn prune_finality(&mut self, height: u64) {
        if self.finality_params.is_some() {
            let below = self.prune_period(height);
            self.fin.prune_below(below);
        }
    }

    /// Votes counted for the link `source -> target` on the active branch.
    pub fn link_tally(&self, source_slot: u64, target_slot: u64) -> LinkTally {
        self.fin.tallies.get(&(source_slot, target_slot)).copied().unwrap_or_default()
    }

    /// Every counted link with its tally, ascending by (source, target).
    pub fn link_tallies(&self) -> Vec<((u64, u64), LinkTally)> {
        self.fin.tallies.iter().map(|(k, v)| (*k, *v)).collect()
    }

    /// The links key `index` of `period` has counted on the active branch.
    pub fn key_links(&self, period: u64, index: u32) -> Vec<(u64, u64)> {
        self.fin.links.get(&(period, index)).cloned().unwrap_or_default()
    }

    pub fn is_ejected(&self, key_id: &Digest64) -> bool {
        self.fin.ejected.contains_key(key_id)
    }

    pub fn ejected_keys(&self) -> Vec<(Digest64, u64)> {
        self.fin.ejected.iter().map(|(k, h)| (*k, *h)).collect()
    }

    /// The link an honest voter signs now (design section 2.3) for a vote in the next block: from the
    /// highest justified checkpoint J to the newest checkpoint `C_t` (t > J) whose votes the next
    /// block may carry. `None` when there is none.
    pub fn vote_target(&self) -> Option<VoteLink> {
        let p = self.finality_params.as_ref()?;
        let next = self.tip_height() + 1;
        if !p.active_at(next) {
            return None;
        }
        let j = self.justified_slot()?;
        let latest = p.slot_of(next.checked_sub(p.vote_delay)?);
        let t = (j + 1..=latest).rev().find(|t| {
            let th = t * p.checkpoint_interval;
            th < next && next <= th + p.vote_window
        })?;
        let th = p.slot_height(t)?;
        Some(VoteLink {
            sig_suite: SIG_SUITE_ML_DSA_87,
            period: p.period_of(th),
            source_slot: j,
            source_id: self.slot_checkpoint_id(j)?,
            target_slot: t,
            target_id: self.slot_checkpoint_id(t)?,
        })
    }

    /// Pool admission of a vote batch for the next block: every entry must verify and add new
    /// weight (no skipped entry). Returns the weight it would add. Changes nothing.
    pub fn check_vote(&self, batch: &VoteBatch) -> Result<u64, VoteReject> {
        let height = self.tip_height() + 1;
        let mut stage = StakeStage::new(self.epoch_supply());
        let tx = batch.to_tx();
        match self.stage_vote_batch(height, &tx, &mut stage, true) {
            Ok(s) => Ok(s.denomination),
            Err(StakeReject::Vote(r)) => Err(r),
            Err(_) => Err(VoteReject::BadEncoding),
        }
    }

    /// Whether the side branch ending at `id` (back to the active chain) carries a vote batch.
    pub fn branch_carries_votes(&self, id: &BlockId) -> bool {
        let mut cursor = *id;
        loop {
            let Some(b) = self.blocks.get(&cursor) else { return false };
            if self.chain.get(b.height as usize).map(|e| e.id) == Some(cursor) {
                return false;
            }
            if b.stake.iter().any(|t| t.kind == StakeKind::VoteBatch) {
                return true;
            }
            cursor = b.parent;
        }
    }

    /// Digest of the finality state for state digest v5.
    pub(crate) fn finality_digest(&self) -> Option<Digest64> {
        let p = self.finality_params.as_ref()?;
        if self.tip_height() < p.activation_height {
            return None;
        }
        let period = p.period_of(self.tip_height());
        Some(crate::hash(b"z0.ledger.finality-digest.v1", &[&p.encode(), &self.fin.digest(period, p.registration_lead())]))
    }

    fn sig_verified(&self, key: &Registration, link: &VoteLink, signature: &[u8]) -> bool {
        let chain = self.params.chain_id;
        let fact = crate::hash(SIG_FACT_DOMAIN, &[&key.key_id, &link.message(&chain), &Sha3_512::digest(signature)]);
        if self.stake_facts.lock().map(|mut f| f.contains(&fact)).unwrap_or(false) {
            return true;
        }
        if !verify_vote(&key.public_key, &chain, link, signature) {
            return false;
        }
        if let Ok(mut f) = self.stake_facts.lock() {
            f.insert(fact);
        }
        true
    }

    fn check_link(&self, height: u64, link: &VoteLink, stage: &FinalityStage) -> Result<(), VoteReject> {
        let p = self.finality_params.as_ref().ok_or(VoteReject::NotActive)?;
        if link.sig_suite != SIG_SUITE_ML_DSA_87 {
            return Err(VoteReject::UnknownSigSuite);
        }
        if link.source_slot >= link.target_slot || link.source_slot < p.root_slot() {
            return Err(VoteReject::BadLink);
        }
        let th = p.slot_height(link.target_slot).ok_or(VoteReject::BadLink)?;
        if link.period != p.period_of(th) {
            return Err(VoteReject::WrongPeriod);
        }
        if th >= height || height < th.saturating_add(p.vote_delay) || height > th.saturating_add(p.vote_window) {
            return Err(VoteReject::OutsideWindow);
        }
        if self.slot_checkpoint_id(link.source_slot) != Some(link.source_id) || self.slot_checkpoint_id(link.target_slot) != Some(link.target_id) {
            return Err(VoteReject::WrongCheckpoint);
        }
        if !self.slot_justified(link.source_slot, stage) {
            return Err(VoteReject::SourceNotJustified);
        }
        Ok(())
    }

    /// Stage a kind 5 vote batch of a block at `height` (parent = tip). `strict` (pools):
    /// skipped entries are errors.
    pub(crate) fn stage_vote_batch(&self, height: u64, tx: &StakeTx, stage: &mut StakeStage, strict: bool) -> Result<StakeSummary, StakeReject> {
        let p = *self.finality_params.as_ref().filter(|p| p.active_at(height)).ok_or(reject(VoteReject::NotActive))?;
        if tx.reference_height != 0 || !tx.proof.is_empty() {
            return Err(reject(VoteReject::BadLink));
        }
        let batch = VoteBatch::from_bytes(&tx.statement).ok_or(reject(VoteReject::BadEncoding))?;
        let fs = &mut stage.finality;
        fs.batches += 1;
        fs.vote_bytes += tx.statement.len();
        if fs.batches > MAX_BLOCK_VOTE_BATCHES || fs.vote_bytes > MAX_BLOCK_VOTE_BYTES {
            return Err(reject(VoteReject::BlockLimit));
        }
        let link = batch.link;
        self.check_link(height, &link, &stage.finality).map_err(reject)?;
        let voters = self.fin.voters(link.period);
        let total = self.vote_denominator(link.period);
        let key = (link.source_slot, link.target_slot);
        let mut added = LinkTally::default();
        let mut new_links: Vec<((u64, u32), (u64, u64))> = vec![];
        for (index, signature) in &batch.entries {
            let r = voters.get(*index as usize).ok_or(reject(VoteReject::UnknownKey))?;
            if self.fin.ejected.contains_key(&r.key_id) || stage.finality.ejected.contains(&r.key_id) {
                if strict {
                    return Err(reject(VoteReject::KeyEjected));
                }
                continue;
            }
            let k = (link.period, *index);
            let own = self.fin.links.get(&k).into_iter().flatten().copied().chain(stage.finality.links.iter().filter(|(x, _)| *x == k).map(|(_, l)| *l));
            let mut counted = false;
            for l in own {
                if l == key {
                    counted = true;
                    continue;
                }
                match slot_offence(l, key) {
                    Some(Offence::Double) => return Err(reject(VoteReject::DoubleVote)),
                    Some(Offence::Surround) => return Err(reject(VoteReject::SurroundVote)),
                    None => {}
                }
            }
            if !self.sig_verified(r, &link, signature) {
                return Err(reject(VoteReject::BadSignature));
            }
            if counted {
                if strict {
                    return Err(reject(VoteReject::AlreadyCounted));
                }
                continue;
            }
            added.weight = added.weight.checked_add(r.denomination).ok_or(reject(VoteReject::BlockLimit))?;
            added.count += 1;
            new_links.push((k, key));
        }
        let fs = &mut stage.finality;
        if added.count > 0 {
            let before = self.link_tally(key.0, key.1);
            let staged = fs.tallies.get(&key).copied().unwrap_or_default();
            let prior = before.weight + staged.weight;
            let after = prior.checked_add(added.weight).ok_or(reject(VoteReject::BlockLimit))?;
            let entry = fs.tallies.entry(key).or_default();
            entry.weight += added.weight;
            entry.count += added.count;
            fs.links.extend(new_links);
            if !p.is_quorum(prior, total) && p.is_quorum(after, total) {
                let justified = key.1 == p.root_slot() || self.fin.justified.contains_key(&key.1) || fs.justified.contains(&key.1);
                if !justified {
                    fs.justified.push(key.1);
                }
                if key.1 == key.0 + 1 {
                    let f = self.fin.final_slot.into_iter().chain(fs.final_slot).max();
                    fs.final_slot = Some(f.map_or(key.0, |f| f.max(key.0)));
                }
            }
        }
        Ok(StakeSummary {
            kind: tx.kind,
            nullifiers: vec![],
            vote_nullifier: None,
            exit_tag: None,
            bond_commitment: None,
            epoch: Some(link.period),
            denomination: added.weight,
            claim_amount: 0,
            fee: 0,
        })
    }

    /// Stage a kind 6 vote evidence transaction of a block at `height`.
    pub(crate) fn stage_vote_evidence(&self, height: u64, tx: &StakeTx, stage: &mut StakeStage) -> Result<StakeSummary, StakeReject> {
        let p = *self.finality_params.as_ref().filter(|p| height >= p.activation_height).ok_or(reject(VoteReject::NotActive))?;
        if tx.reference_height != 0 {
            return Err(reject(VoteReject::BadLink));
        }
        let ev = VoteEvidence::from_bytes(&tx.statement).ok_or(reject(VoteReject::BadEncoding))?;
        stage.finality.evidence += 1;
        if stage.finality.evidence > MAX_BLOCK_VOTE_EVIDENCE {
            return Err(reject(VoteReject::BlockLimit));
        }
        let (a, b) = (&ev.first.0, &ev.second.0);
        if offence(a, b).is_none() {
            return Err(reject(VoteReject::NotAnOffence));
        }
        let period = a.period;
        if period > p.period_of(height) {
            return Err(reject(VoteReject::NotAnOffence));
        }
        let period_epoch = self.stake_epoch_of(period.saturating_mul(p.key_period_blocks));
        if self.stake_epoch_of(height) > period_epoch.saturating_add(EVIDENCE_EPOCHS) {
            return Err(reject(VoteReject::EvidenceExpired));
        }
        let reg = AttestationStatement::from_bytes(&ev.registration).map_err(|_| reject(VoteReject::BadRegistration))?;
        if reg.canonical_bytes().ok().as_deref() != Some(ev.registration.as_slice()) || reg.duty_id != z0_stake::session_key_duty_id(period) {
            return Err(reject(VoteReject::BadRegistration));
        }
        let pk = &reg.session_public_key;
        let chain = self.params.chain_id;
        if !verify_vote(pk, &chain, a, &ev.first.1) || !verify_vote(pk, &chain, b, &ev.second.1) {
            return Err(reject(VoteReject::BadSignature));
        }
        let id = key_id(pk);
        // The registration is this branch's own (the same attestation), or its proof verifies
        // against the context its public fields describe (another branch, like kind 4). A
        // period below `retained_period` may already be pruned on some nodes, so it always needs
        // the proof.
        let on_branch = period >= self.retained_period(height)
            && self
                .fin
                .registrations
                .get(&period)
                .is_some_and(|list| list.iter().any(|r| r.key_id == id && r.vote_nullifier == reg.vote_nullifier));
        if !on_branch || !tx.proof.is_empty() {
            if tx.proof.is_empty() {
                return Err(reject(VoteReject::BadRegistration));
            }
            // the carried registration proof is of the evidence transaction's stake suite
            self.verify_carried_attestation_suite(&ev.registration, &tx.proof, &reg, tx.proof_suite, height)?;
        }
        if self.fin.ejected.contains_key(&id) || stage.finality.ejected.contains(&id) {
            return Err(reject(VoteReject::AlreadyEjected));
        }
        stage.finality.ejected.push(id);
        Ok(StakeSummary {
            kind: tx.kind,
            nullifiers: vec![],
            vote_nullifier: Some(id),
            exit_tag: None,
            bond_commitment: None,
            epoch: Some(period),
            denomination: reg.denomination.atomic(),
            claim_amount: 0,
            fee: 0,
        })
    }
}

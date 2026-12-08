//! Registry updates signed by the governance key set (docs/governance.md).
//!
//! The genesis block pins a governance key set: ML-DSA-87 public keys (at most
//! [`MAX_GOVERNANCE_KEYS`]) and a threshold. A [`RegistryUpdate`] signed by at
//! least `threshold` distinct keys of the set changes one registry entry, at an activation height
//! at least `delay` blocks after the block that includes it (main and test: 20,160).
//!
//! **What an update can do.** Exactly the [`ActionKind`]s:
//! * add a child or anchor chain of a supported format, disable or enable a registry entry
//!   (the ledger carries these payloads; the node's [`GovernancePolicy`] decodes and checks
//!   them). The kind `set_treasury` exists in the format and the node's policy refuses it;
//! * rotate the governance key set (the ledger decodes and checks it);
//! * cancel a pending update before its activation height (takes effect when included).
//!
//! **What it can never do.** There is no action for emission, supply, fees, proof suites,
//! consensus rules, the delay, or anyone's notes: the ledger has no code path from an update to
//! any of them. Changing those needs new software (a protocol activation).
//!
//! **Transport.** An update is carried in the stake section as kind 7 (`StakeKind::RegistryUpdate`):
//! statement = [`RegistryUpdate::to_bytes`], empty proof, reference height 0, suite 1. It pays no
//! fee: only key holders can produce a valid one.
//!
//! **Rules at inclusion height h** (all against the branch's updates before it):
//! * `sequence` is exactly the number of updates included before it on this branch;
//! * signatures: strictly increasing key indexes into the key set in force at h, at least the
//!   threshold in force at h, each valid over [`RegistryUpdate::signing_bytes`] with the
//!   context (chain id, protocol version, validation tag);
//! * cancel: `activation_height == h`, the target is an earlier, uncancelled, non-cancel update
//!   whose activation height is above h;
//! * otherwise: `h + delay <= activation_height <= h + delay + MAX_ACTIVATION_HORIZON`.
//!
//! **State.** The list of included updates with their cancel heights. The registry at height h is
//! the genesis registry plus the uncancelled updates with `activation_height <= h`, in sequence
//! order. Disconnecting a block removes its updates and its cancels. The list enters
//! `state_digest`.

use sha3::{Digest, Sha3_512};
use z0_crypto::{verify_authorization, Context, AUTHORIZATION_KEY_BYTES, AUTHORIZATION_SIGNATURE_BYTES};
use z0_relation::{ChainId, Digest64};

use crate::stake::{StakeKind, StakeTx};

/// Most keys in a governance key set.
pub const MAX_GOVERNANCE_KEYS: usize = 5;
/// Largest action payload.
pub const MAX_ACTION_PAYLOAD_BYTES: usize = 16 * 1024;
/// Most registry updates in one block.
pub const MAX_BLOCK_GOVERNANCE_UPDATES: usize = 4;
/// Farthest an activation height may lie beyond `inclusion + delay` (about half a year at 30 s).
pub const MAX_ACTIVATION_HORIZON: u64 = 525_600;
/// Delay of main and test networks (one week at 30 s).
pub const MAINNET_DELAY: u64 = 20_160;
/// Delay of dev networks with governance.
pub const DEV_DELAY: u64 = 20;
/// Encoding version of [`RegistryUpdate`].
pub const UPDATE_VERSION: u8 = 1;
/// Largest encoded update.
pub const MAX_GOVERNANCE_STATEMENT_BYTES: usize =
    1 + 8 + 8 + 1 + 4 + MAX_ACTION_PAYLOAD_BYTES + 1 + MAX_GOVERNANCE_KEYS * (1 + AUTHORIZATION_SIGNATURE_BYTES);

const SIGN_DOMAIN: &[u8] = b"z0.governance.registry-update.v1";
const DIGEST_DOMAIN: &[u8] = b"z0.ledger.governance.v1";

/// What an update does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActionKind {
    SetTreasury = 1,
    AddChain = 2,
    DisableEntry = 3,
    EnableEntry = 4,
    RotateKeys = 5,
    Cancel = 6,
}

impl ActionKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::SetTreasury,
            2 => Self::AddChain,
            3 => Self::DisableEntry,
            4 => Self::EnableEntry,
            5 => Self::RotateKeys,
            6 => Self::Cancel,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::SetTreasury => "set_treasury",
            Self::AddChain => "add_chain",
            Self::DisableEntry => "disable_entry",
            Self::EnableEntry => "enable_entry",
            Self::RotateKeys => "rotate_keys",
            Self::Cancel => "cancel",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::SetTreasury, Self::AddChain, Self::DisableEntry, Self::EnableEntry, Self::RotateKeys, Self::Cancel]
            .into_iter()
            .find(|k| k.name() == name)
    }
}

/// Genesis governance rules. Set once, before any block (`Ledger::set_governance`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceParams {
    /// ML-DSA-87 public keys, 1 to [`MAX_GOVERNANCE_KEYS`], distinct.
    pub keys: Vec<Vec<u8>>,
    /// Distinct signatures an update needs, 1 to `keys.len()`.
    pub threshold: u8,
    /// Least number of blocks between inclusion and activation (at least 1).
    pub delay: u64,
}

impl GovernanceParams {
    pub fn validate(&self) -> Result<(), String> {
        check_key_set(&self.keys, self.threshold)?;
        if self.delay == 0 {
            return Err("governance delay must be at least 1 block".into());
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_key_set(&self.keys, self.threshold);
        out.extend_from_slice(&self.delay.to_be_bytes());
        out
    }
}

fn check_key_set(keys: &[Vec<u8>], threshold: u8) -> Result<(), String> {
    if keys.is_empty() || keys.len() > MAX_GOVERNANCE_KEYS {
        return Err(format!("governance needs 1 to {MAX_GOVERNANCE_KEYS} keys"));
    }
    if threshold == 0 || threshold as usize > keys.len() {
        return Err("governance threshold must be 1 to the number of keys".into());
    }
    for (i, k) in keys.iter().enumerate() {
        if k.len() != AUTHORIZATION_KEY_BYTES {
            return Err(format!("governance key {i} is not an ML-DSA-87 public key"));
        }
        if keys[..i].contains(k) {
            return Err(format!("governance key {i} repeats"));
        }
    }
    Ok(())
}

/// Payload of [`ActionKind::RotateKeys`]: threshold, count, keys.
pub fn encode_key_set(keys: &[Vec<u8>], threshold: u8) -> Vec<u8> {
    let mut out = vec![threshold, keys.len() as u8];
    for k in keys {
        out.extend_from_slice(k);
    }
    out
}

/// Inverse of [`encode_key_set`], with the key set rules.
pub fn decode_key_set(payload: &[u8]) -> Option<(Vec<Vec<u8>>, u8)> {
    let (&threshold, rest) = payload.split_first()?;
    let (&n, rest) = rest.split_first()?;
    if rest.len() != n as usize * AUTHORIZATION_KEY_BYTES {
        return None;
    }
    let keys: Vec<Vec<u8>> = rest.chunks(AUTHORIZATION_KEY_BYTES).map(<[u8]>::to_vec).collect();
    check_key_set(&keys, threshold).ok()?;
    Some((keys, threshold))
}

/// Seed of deterministic dev governance key `i` (NOT secret: dev networks only; main and test
/// refuse these keys).
pub fn dev_key_seed(i: u8) -> [u8; 32] {
    let mut h = sha3::Sha3_256::new();
    h.update(b"z0.dev.governance-key.v1");
    h.update([i]);
    h.finalize().into()
}

/// Deterministic dev governance key `i` (0, 1 or 2 in the default dev set).
pub fn dev_key(i: u8) -> z0_crypto::AuthorizationKey {
    z0_crypto::AuthorizationKey::from_backup_seed(zeroize::Zeroizing::new(dev_key_seed(i))).expect("a seed makes a key")
}

/// SHA3-256 fingerprint of a governance public key (how RPC and the explorer name keys).
pub fn key_fingerprint(key: &[u8]) -> [u8; 32] {
    sha3::Sha3_256::digest(key).into()
}

/// The signing context: chain id, protocol version and validation tag.
pub fn signing_context(chain_id: &ChainId, protocol_version: u32, validation_tag: &[u8; 32]) -> Context {
    Context { chain_id: *chain_id, protocol_version, output_tag: *validation_tag }
}

/// One signed registry update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryUpdate {
    pub sequence: u64,
    pub activation_height: u64,
    pub kind: ActionKind,
    pub payload: Vec<u8>,
    /// (key index, ML-DSA-87 signature), strictly increasing key index.
    pub signatures: Vec<(u8, Vec<u8>)>,
}

impl RegistryUpdate {
    /// An unsigned update (sign with [`RegistryUpdate::sign_message`] and add signatures).
    pub fn new(sequence: u64, activation_height: u64, kind: ActionKind, payload: Vec<u8>) -> Self {
        Self { sequence, activation_height, kind, payload, signatures: vec![] }
    }

    /// A cancel of update `target`, included at `height`.
    pub fn cancel(sequence: u64, height: u64, target: u64) -> Self {
        Self::new(sequence, height, ActionKind::Cancel, target.to_be_bytes().to_vec())
    }

    /// The bytes every signer signs (everything but the signatures).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGN_DOMAIN.len() + 22 + self.payload.len());
        out.extend_from_slice(SIGN_DOMAIN);
        out.push(UPDATE_VERSION);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.activation_height.to_be_bytes());
        out.push(self.kind as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Add a signature, keeping key indexes sorted (replaces one by the same index).
    pub fn add_signature(&mut self, index: u8, signature: Vec<u8>) {
        self.signatures.retain(|(i, _)| *i != index);
        self.signatures.push((index, signature));
        self.signatures.sort_by_key(|(i, _)| *i);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![UPDATE_VERSION];
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.activation_height.to_be_bytes());
        out.push(self.kind as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out.push(self.signatures.len() as u8);
        for (i, s) in &self.signatures {
            out.push(*i);
            out.extend_from_slice(s);
        }
        out
    }

    /// Canonical decoding: exact length, known kind, bounded payload, at most
    /// [`MAX_GOVERNANCE_KEYS`] signatures with strictly increasing key indexes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_GOVERNANCE_STATEMENT_BYTES {
            return None;
        }
        let mut at = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let out = bytes.get(at..at.checked_add(n)?)?;
            at += n;
            Some(out)
        };
        if take(1)?[0] != UPDATE_VERSION {
            return None;
        }
        let sequence = u64::from_be_bytes(take(8)?.try_into().ok()?);
        let activation_height = u64::from_be_bytes(take(8)?.try_into().ok()?);
        let kind = ActionKind::from_byte(take(1)?[0])?;
        let len = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
        if len > MAX_ACTION_PAYLOAD_BYTES {
            return None;
        }
        let payload = take(len)?.to_vec();
        let n = take(1)?[0] as usize;
        if n > MAX_GOVERNANCE_KEYS {
            return None;
        }
        let mut signatures: Vec<(u8, Vec<u8>)> = Vec::with_capacity(n);
        for _ in 0..n {
            let index = take(1)?[0];
            if signatures.last().is_some_and(|(last, _)| index <= *last) {
                return None;
            }
            signatures.push((index, take(AUTHORIZATION_SIGNATURE_BYTES)?.to_vec()));
        }
        if at != bytes.len() {
            return None;
        }
        Some(Self { sequence, activation_height, kind, payload, signatures })
    }

    /// The update as a stake-section transaction (kind 7).
    pub fn to_stake_tx(&self) -> StakeTx {
        StakeTx::new(StakeKind::RegistryUpdate, self.to_bytes(), vec![], 0)
    }

    /// The target of a cancel.
    pub fn cancel_target(&self) -> Option<u64> {
        (self.kind == ActionKind::Cancel).then(|| self.payload.as_slice().try_into().ok().map(u64::from_be_bytes))?
    }
}

/// Checks the payloads the ledger does not interpret (kinds 1 to 4). The node decodes them
/// (treasury scripts, anchor chain specs of a supported format, entry ids) and refuses anything
/// else. `earlier` is every update before this one on the branch (cancelled ones included,
/// with their cancel height).
pub trait GovernancePolicy: Send + Sync {
    fn check_action(&self, kind: ActionKind, payload: &[u8], activation_height: u64, earlier: &[UpdateRecord]) -> Result<(), String>;
}

/// Accepts any bounded payload. Ledger tests and chains whose registry has no node policy.
pub struct AnyPayload;

impl GovernancePolicy for AnyPayload {
    fn check_action(&self, _: ActionKind, _: &[u8], _: u64, _: &[UpdateRecord]) -> Result<(), String> {
        Ok(())
    }
}

/// One included update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateRecord {
    pub sequence: u64,
    pub inclusion_height: u64,
    pub activation_height: u64,
    pub kind: ActionKind,
    pub payload: Vec<u8>,
    /// SHA3-512 of the encoded update.
    pub id: Digest64,
    /// Height of the block that included a cancel of this update.
    pub cancelled_at: Option<u64>,
}

impl UpdateRecord {
    /// In force at height `h` (not a cancel, not cancelled, activation reached).
    pub fn applied_at(&self, h: u64) -> bool {
        self.kind != ActionKind::Cancel && self.cancelled_at.is_none() && self.activation_height <= h
    }

    /// Waiting for its activation height at `h`.
    pub fn pending_at(&self, h: u64) -> bool {
        self.kind != ActionKind::Cancel && self.cancelled_at.is_none() && self.activation_height > h
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GovernanceReject {
    /// The chain has no governance key set.
    NotEnabled,
    /// Proof, reference height or suite set on a kind 7 transaction.
    Transport,
    Decode,
    Sequence { expected: u64, got: u64 },
    ActivationTooEarly,
    ActivationTooLate,
    /// A key index outside the key set in force.
    BadSigner,
    BelowThreshold,
    BadSignature,
    CancelTarget,
    BadKeySet,
    TooManyInBlock,
    Policy(String),
}

/// Undo of one block's updates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GovernanceUndo {
    appended: usize,
    /// Sequence numbers this block cancelled.
    cancelled: Vec<u64>,
}

/// Updates of one branch, in sequence order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GovernanceState {
    updates: Vec<UpdateRecord>,
}

impl GovernanceState {
    pub fn updates(&self) -> &[UpdateRecord] {
        &self.updates
    }

    pub fn next_sequence(&self) -> u64 {
        self.updates.len() as u64
    }

    /// The key set and threshold in force at height `h`: genesis, then each applied rotation.
    pub fn keys_at(&self, params: &GovernanceParams, h: u64) -> (Vec<Vec<u8>>, u8) {
        let mut out = (params.keys.clone(), params.threshold);
        for u in self.updates.iter().filter(|u| u.kind == ActionKind::RotateKeys && u.applied_at(h)) {
            if let Some(set) = decode_key_set(&u.payload) {
                out = set;
            }
        }
        out
    }

    /// Updates in force at `h` (kinds 1 to 5), in sequence order.
    pub fn applied_at(&self, h: u64) -> impl Iterator<Item = &UpdateRecord> {
        self.updates.iter().filter(move |u| u.applied_at(h))
    }

    /// Updates waiting for activation at `h`.
    pub fn pending_at(&self, h: u64) -> impl Iterator<Item = &UpdateRecord> {
        self.updates.iter().filter(move |u| u.pending_at(h))
    }

    /// Validate `statement` included at `height`, after `staged` (earlier updates of the same
    /// block), and return its record.
    pub fn check(
        &self,
        params: &GovernanceParams,
        context: &Context,
        policy: &dyn GovernancePolicy,
        height: u64,
        statement: &[u8],
        staged: &[UpdateRecord],
    ) -> Result<UpdateRecord, GovernanceReject> {
        let u = RegistryUpdate::from_bytes(statement).ok_or(GovernanceReject::Decode)?;
        if staged.len() >= MAX_BLOCK_GOVERNANCE_UPDATES {
            return Err(GovernanceReject::TooManyInBlock);
        }
        let expected = self.next_sequence() + staged.len() as u64;
        if u.sequence != expected {
            return Err(GovernanceReject::Sequence { expected, got: u.sequence });
        }
        let earlier: Vec<UpdateRecord> = self.updates.iter().chain(staged).cloned().collect();
        match u.kind {
            ActionKind::Cancel => {
                if u.activation_height != height {
                    return Err(GovernanceReject::CancelTarget);
                }
                let target = u.cancel_target().ok_or(GovernanceReject::CancelTarget)?;
                let t = earlier.get(usize::try_from(target).map_err(|_| GovernanceReject::CancelTarget)?).ok_or(GovernanceReject::CancelTarget)?;
                let cancelled_in_block = staged.iter().any(|s| s.kind == ActionKind::Cancel && s.payload == u.payload);
                if !t.pending_at(height) || cancelled_in_block {
                    return Err(GovernanceReject::CancelTarget);
                }
            }
            kind => {
                let earliest = height.checked_add(params.delay).ok_or(GovernanceReject::ActivationTooLate)?;
                if u.activation_height < earliest {
                    return Err(GovernanceReject::ActivationTooEarly);
                }
                if u.activation_height - earliest > MAX_ACTIVATION_HORIZON {
                    return Err(GovernanceReject::ActivationTooLate);
                }
                if kind == ActionKind::RotateKeys {
                    decode_key_set(&u.payload).ok_or(GovernanceReject::BadKeySet)?;
                } else {
                    policy.check_action(kind, &u.payload, u.activation_height, &earlier).map_err(GovernanceReject::Policy)?;
                }
            }
        }
        let (keys, threshold) = self.keys_at(params, height);
        if u.signatures.len() < threshold as usize {
            return Err(GovernanceReject::BelowThreshold);
        }
        let message = u.signing_bytes();
        for (index, signature) in &u.signatures {
            let key = keys.get(*index as usize).ok_or(GovernanceReject::BadSigner)?;
            verify_authorization(key, context, &message, signature).map_err(|_| GovernanceReject::BadSignature)?;
        }
        Ok(UpdateRecord {
            sequence: u.sequence,
            inclusion_height: height,
            activation_height: u.activation_height,
            kind: u.kind,
            payload: u.payload,
            id: Sha3_512::digest(statement).into(),
            cancelled_at: None,
        })
    }

    /// Append one block's checked records (and mark the targets of its cancels).
    pub fn apply(&mut self, height: u64, staged: Vec<UpdateRecord>) -> GovernanceUndo {
        let mut undo = GovernanceUndo { appended: staged.len(), cancelled: vec![] };
        for r in staged {
            if r.kind == ActionKind::Cancel {
                if let Some(t) = r.payload.as_slice().try_into().ok().map(u64::from_be_bytes) {
                    if let Some(target) = self.updates.get_mut(t as usize) {
                        target.cancelled_at = Some(height);
                        undo.cancelled.push(t);
                    }
                }
            }
            self.updates.push(r);
        }
        undo
    }

    pub fn revert(&mut self, undo: GovernanceUndo) {
        self.updates.truncate(self.updates.len().saturating_sub(undo.appended));
        for t in undo.cancelled {
            if let Some(target) = self.updates.get_mut(t as usize) {
                target.cancelled_at = None;
            }
        }
    }

    /// This state after the registry updates (kind 7) of a block at `height`, every rule checked.
    /// For a per-branch view kept outside the ledger (headers of a side branch).
    pub fn after_block(
        &self,
        params: &GovernanceParams,
        context: &Context,
        policy: &dyn GovernancePolicy,
        height: u64,
        stake: &[StakeTx],
    ) -> Result<Self, GovernanceReject> {
        let mut staged = Vec::new();
        for tx in stake.iter().filter(|t| t.kind == StakeKind::RegistryUpdate) {
            check_transport(tx)?;
            staged.push(self.check(params, context, policy, height, &tx.statement, &staged)?);
        }
        let mut out = self.clone();
        if !staged.is_empty() {
            out.apply(height, staged);
        }
        Ok(out)
    }

    /// Commitment to the rules and every included update (for `state_digest`).
    pub fn digest(&self, params: &GovernanceParams) -> Digest64 {
        let mut h = Sha3_512::new();
        h.update(DIGEST_DOMAIN);
        let p = params.encode();
        h.update((p.len() as u64).to_be_bytes());
        h.update(&p);
        h.update((self.updates.len() as u64).to_be_bytes());
        for u in &self.updates {
            h.update(u.sequence.to_be_bytes());
            h.update(u.inclusion_height.to_be_bytes());
            h.update(u.activation_height.to_be_bytes());
            h.update([u.kind as u8]);
            h.update(u.id);
            h.update(u.cancelled_at.map_or([0u8; 9], |c| {
                let mut b = [1u8; 9];
                b[1..].copy_from_slice(&c.to_be_bytes());
                b
            }));
        }
        h.finalize().into()
    }
}

/// Kind 7 carries no proof, reference height 0, suite 1.
pub(crate) fn check_transport(tx: &StakeTx) -> Result<(), GovernanceReject> {
    if !tx.proof.is_empty() || tx.reference_height != 0 || tx.proof_suite != crate::stake::DEFAULT_STAKE_PROOF_SUITE {
        return Err(GovernanceReject::Transport);
    }
    Ok(())
}

/// Payload formats of the actions the ledger does not interpret (`z0_mining::governance` gives
/// them meaning; wallets build them here).
pub mod payload {
    /// Longest treasury script.
    pub const MAX_TREASURY_SCRIPT_BYTES: usize = 128;

    /// What a set-treasury update changes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TreasuryTarget {
        Sha256d,
        Quantus,
        Anchor(u8),
    }

    pub fn encode_set_treasury(target: TreasuryTarget, bytes: &[u8]) -> Vec<u8> {
        let (t, id) = match target {
            TreasuryTarget::Sha256d => (0, 0),
            TreasuryTarget::Quantus => (1, 0),
            TreasuryTarget::Anchor(id) => (2, id),
        };
        let mut out = vec![t, id];
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
        out
    }

    pub fn decode_set_treasury(payload: &[u8]) -> Option<(TreasuryTarget, Vec<u8>)> {
        let [t, id, l0, l1, rest @ ..] = payload else { return None };
        if rest.len() != u16::from_be_bytes([*l0, *l1]) as usize || rest.is_empty() || rest.len() > MAX_TREASURY_SCRIPT_BYTES {
            return None;
        }
        let target = match (t, id) {
            (0, 0) => TreasuryTarget::Sha256d,
            (1, 0) if rest.len() == 32 => TreasuryTarget::Quantus,
            (2, id) => TreasuryTarget::Anchor(*id),
            _ => return None,
        };
        Some((target, rest.to_vec()))
    }

    pub fn encode_entry(id: u8) -> Vec<u8> {
        vec![id]
    }
}
crate::snap_struct!(GovernanceState { updates });
crate::snap_struct!(GovernanceUndo { appended, cancelled });
crate::snap_struct!(UpdateRecord { sequence, inclusion_height, activation_height, kind, payload, id, cancelled_at });
crate::snap_units!(ActionKind { SetTreasury, AddChain, DisableEntry, EnableEntry, RotateKeys, Cancel });


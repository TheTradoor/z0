//! Native block issuance enforced by consensus: 60% miner, 30% stakers, 10% development, and 60% / 40% / 0 once the development share ends (main and test, height 3,153,601).
//!
//! Every reward output is a RecipientV2 payment note whose **public opening** travels in the
//! block (`BlockBody::reward_openings`, same order as `reward_outputs`). Validators rebuild each
//! note from the opening and require the exact commitment, so amounts and recipients are public
//! for reward notes only (like a transparent coinbase). The opening holds the recipient's public
//! capability, amount, serial and blinding. It holds no spending or nullifier secret, so
//! publishing it does not link later spends.
//!
//! Rules per block at height `h >= 1`. The budget is
//! `SupplyState::new(issued_before, 0).block_budget(h)`: the scheduled subsidy clipped to the
//! capacity left under `ISSUANCE_CAP`, then split 60/30/10. `issued_before` is the ledger's
//! cumulative issuance through the parent. There are no burns in the ledger yet; burns would not
//! restore capacity anyway, so burned = 0 is exact for the budget.
//! * exactly one `Miner` note for `budget.miner()` to any capability on this chain;
//! * exactly one `Development` note for `budget.development_maintenance()` to the configured
//!   development capability;
//! * never a `Staking` note: under the epoch staking model (D9, P3/P4) the block's 30% share is
//!   added to the epoch budget `B_e` and paid only by attestation claims in the next epoch
//!   (`stake.rs`); the coinbase refuses `Staking` openings. Unclaimed budget is never issued.
//! * **Zero shares have no note.** A share that is 0 (development once the capped subsidy is
//!   below 10 atoms; both once the cap is reached) must not appear, and a note with amount 0 is
//!   refused. Once the cap is reached, blocks carry no reward outputs at all.
//!
//! The block issues `miner + development` (+ earned staking, 0 for now); `check` returns it and
//! the ledger adds it to its cumulative counter.
//!
//! Fees go to the miner: the miner note is the miner share plus the
//! block's fees, checked by `check_fees` after the ledger stages every transaction. Fees are not
//! issuance.

use z0_core::{Amount, BlockBudget, EmissionParams, SupplyState};
use z0_relation::{Digest64, NoteOpening, NoteParameters, NotePolicy, RecipientCapability, NATIVE_ASSET_ID};

use crate::RewardPolicy;

/// Largest accepted opening (role + capability + amount + serial + blinding).
pub const MAX_REWARD_OPENING_BYTES: usize = 4096;
const OPENING_VERSION: u8 = 1;
/// Compact forms, accepted only on a chain with note version 3 (`CompactRewardOpening`).
const IMPLIED_OPENING_VERSION: u8 = 2;
const HANDLE_OPENING_VERSION: u8 = 3;
const CREDIT_OPENING_VERSION: u8 = 5;
const CLAIM_OPENING_VERSION: u8 = 6;
/// version | role | slot | amount | serial | blinding
pub const IMPLIED_REWARD_OPENING_BYTES: usize = 3 + 72;
/// version | role | handle | amount | serial | blinding
pub const HANDLE_REWARD_OPENING_BYTES: usize = 2 + 32 + 72;
/// version | handle | amount
pub const CREDIT_OPENING_BYTES: usize = 1 + 32 + 8;
/// version | handle | amount | serial | blinding
pub const CLAIM_OPENING_BYTES: usize = 1 + 32 + 72;
/// Most miner notes in one block under [`EmissionIssuance`]: 256 paid miners and the
/// producer's own note.
pub const MAX_MINER_OUTPUTS: usize = 257;
/// Smallest miner note of a block that pays more than one (atoms, 0.01 Z0).
pub const MIN_MINER_OUTPUT_ATOMS: u64 = z0_core::ATOMIC_UNITS_PER_Z0 / 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RewardRole {
    Miner = 0,
    Development = 1,
    Staking = 2,
    /// Emission v2 founders' reward (`EmissionIssuance`): founder 1's note, then founder 2's.
    /// Refused by the dev rule.
    Founder = 3,
    /// Emission v2 genesis premine to the launch reserve (genesis only). Refused by the dev rule.
    LaunchReserve = 4,
    /// The note of a reward account claim, as `Ledger::expand_reward_openings` reports it. An
    /// ordinary note, not under the reward maturity. No block carries an opening with this
    /// role: every reward rule refuses it.
    Claim = 5,
}

impl RewardRole {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Miner),
            1 => Some(Self::Development),
            2 => Some(Self::Staking),
            3 => Some(Self::Founder),
            4 => Some(Self::LaunchReserve),
            5 => Some(Self::Claim),
            _ => None,
        }
    }
}

/// Public opening of one reward note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewardOpening {
    pub role: RewardRole,
    /// `RecipientCapability::to_bytes()` of the recipient.
    pub capability: Vec<u8>,
    pub amount: u64,
    pub serial: [u8; 32],
    pub blinding: [u8; 32],
}

impl RewardOpening {
    /// version u8 | role u8 | capability len u16 BE | capability | amount u64 BE | serial | blinding
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.capability.len() + 72);
        out.push(OPENING_VERSION);
        out.push(self.role as u8);
        out.extend_from_slice(&(self.capability.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.capability);
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.serial);
        out.extend_from_slice(&self.blinding);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        if b.len() > MAX_REWARD_OPENING_BYTES || b.len() < 4 + 72 {
            return Err("reward opening size".into());
        }
        if b[0] != OPENING_VERSION {
            return Err("reward opening version".into());
        }
        let role = RewardRole::from_byte(b[1]).ok_or("reward opening role")?;
        let cap_len = u16::from_be_bytes([b[2], b[3]]) as usize;
        if b.len() != 4 + cap_len + 72 {
            return Err("reward opening length".into());
        }
        let capability = b[4..4 + cap_len].to_vec();
        let rest = &b[4 + cap_len..];
        Ok(Self {
            role,
            capability,
            amount: u64::from_be_bytes(rest[..8].try_into().unwrap()),
            serial: rest[8..40].try_into().unwrap(),
            blinding: rest[40..72].try_into().unwrap(),
        })
    }

    /// The note commitment this opening defines on `chain_id` at `creation_version`.
    pub fn commitment(&self, chain_id: [u8; 32], creation_version: u32) -> Result<Digest64, String> {
        let cap = RecipientCapability::from_bytes(&self.capability, chain_id).map_err(|e| format!("reward capability: {e:?}"))?;
        let note = NoteOpening::new_recipient(
            NoteParameters {
                chain_id,
                creation_version,
                asset_id: NATIVE_ASSET_ID,
                amount: Amount::from_atomic(self.amount),
                serial: self.serial,
                policy: NotePolicy::Payment,
            },
            &cap,
            self.blinding,
        )
        .map_err(|e| format!("reward note: {e:?}"))?;
        Ok(note.commitment())
    }
}

/// A reward opening as a block of a note version 3 chain carries it. The note is the same in
/// every form: the ledger expands a compact form to the full [`RewardOpening`]
/// (`Ledger::expand_reward_openings`) and checks that one, so the rules of the reward policy
/// do not depend on the form.
///
/// * `Full`: the opening with its capability (about 1.8 KB). On a version 3 chain only the
///   miner's opening may have this form (a miner whose address is not registered).
/// * `Implied`: `2 | role | slot | amount | serial | blinding` (75 bytes). The capability is the
///   one the chain's rules fix for `(role, slot)`: the development capability (slot 0), founder
///   1 or 2 (slot 1 or 2), the launch reserve (slot 0). Nothing about the recipient is in the
///   block, because every node already has it from the network parameters.
/// * `ByHandle`: `3 | 0 | handle | amount | serial | blinding` (106 bytes). The miner's
///   capability is the one registered under `handle` (short-addresses.md) before this block.
/// * `Credit`: `5 | handle | amount` (41 bytes). Part of the miner amount paid to the reward
///   account of `handle` instead of a note: no serial, no blinding, no reward output.
/// * `Claim`: `6 | handle | amount | serial | blinding` (105 bytes). The mature credits of
///   `handle` leave its account as one note of `amount` to the registered capability. It
///   issues nothing.
///
/// `Credit` and `Claim` are taken only on a chain with reward accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompactRewardOpening {
    Full(RewardOpening),
    Implied { role: RewardRole, slot: u8, amount: u64, serial: [u8; 32], blinding: [u8; 32] },
    ByHandle { handle: [u8; 32], amount: u64, serial: [u8; 32], blinding: [u8; 32] },
    Credit { handle: [u8; 32], amount: u64 },
    Claim { handle: [u8; 32], amount: u64, serial: [u8; 32], blinding: [u8; 32] },
}

impl CompactRewardOpening {
    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        let tail = |rest: &[u8]| -> (u64, [u8; 32], [u8; 32]) {
            (u64::from_be_bytes(rest[..8].try_into().unwrap()), rest[8..40].try_into().unwrap(), rest[40..72].try_into().unwrap())
        };
        match b.first() {
            Some(&IMPLIED_OPENING_VERSION) => {
                if b.len() != IMPLIED_REWARD_OPENING_BYTES {
                    return Err("implied reward opening length".into());
                }
                let role = RewardRole::from_byte(b[1]).ok_or("reward opening role")?;
                let (amount, serial, blinding) = tail(&b[3..]);
                Ok(Self::Implied { role, slot: b[2], amount, serial, blinding })
            }
            Some(&HANDLE_OPENING_VERSION) => {
                if b.len() != HANDLE_REWARD_OPENING_BYTES {
                    return Err("reward opening by handle: length".into());
                }
                if b[1] != RewardRole::Miner as u8 {
                    return Err("only the miner is named by handle".into());
                }
                let (amount, serial, blinding) = tail(&b[34..]);
                Ok(Self::ByHandle { handle: b[2..34].try_into().unwrap(), amount, serial, blinding })
            }
            Some(&CREDIT_OPENING_VERSION) => {
                if b.len() != CREDIT_OPENING_BYTES {
                    return Err("reward credit: length".into());
                }
                Ok(Self::Credit { handle: b[1..33].try_into().unwrap(), amount: u64::from_be_bytes(b[33..41].try_into().unwrap()) })
            }
            Some(&CLAIM_OPENING_VERSION) => {
                if b.len() != CLAIM_OPENING_BYTES {
                    return Err("reward claim: length".into());
                }
                let (amount, serial, blinding) = tail(&b[33..]);
                Ok(Self::Claim { handle: b[1..33].try_into().unwrap(), amount, serial, blinding })
            }
            _ => RewardOpening::from_bytes(b).map(Self::Full),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let tail = |out: &mut Vec<u8>, amount: &u64, serial: &[u8; 32], blinding: &[u8; 32]| {
            out.extend_from_slice(&amount.to_be_bytes());
            out.extend_from_slice(serial);
            out.extend_from_slice(blinding);
        };
        match self {
            Self::Full(o) => o.to_bytes(),
            Self::Implied { role, slot, amount, serial, blinding } => {
                let mut out = vec![IMPLIED_OPENING_VERSION, *role as u8, *slot];
                tail(&mut out, amount, serial, blinding);
                out
            }
            Self::ByHandle { handle, amount, serial, blinding } => {
                let mut out = vec![HANDLE_OPENING_VERSION, RewardRole::Miner as u8];
                out.extend_from_slice(handle);
                tail(&mut out, amount, serial, blinding);
                out
            }
            Self::Credit { handle, amount } => {
                let mut out = vec![CREDIT_OPENING_VERSION];
                out.extend_from_slice(handle);
                out.extend_from_slice(&amount.to_be_bytes());
                out
            }
            Self::Claim { handle, amount, serial, blinding } => {
                let mut out = vec![CLAIM_OPENING_VERSION];
                out.extend_from_slice(handle);
                tail(&mut out, amount, serial, blinding);
                out
            }
        }
    }
}

/// The slots a fixed role can have (`RewardPolicy::fixed_capability`).
pub const FIXED_REWARD_SLOTS: [u8; 3] = [0, 1, 2];

/// Consensus split for a block at `height` when `issued_before` atoms were already issued:
/// (miner, staking budget, development) atoms of the capped subsidy.
pub fn block_split(height: u64, issued_before: u64) -> Result<(u64, u64, u64), String> {
    let supply = SupplyState::new(Amount::from_atomic(issued_before), Amount::ZERO).map_err(|e| format!("issued supply: {e:?}"))?;
    let b = supply.block_budget(height);
    Ok((b.miner().atomic(), b.staking_budget().atomic(), b.development_maintenance().atomic()))
}

/// The 60/30/10 issuance rule.
pub struct SplitIssuance {
    pub chain_id: [u8; 32],
    pub protocol_version: u32,
    /// `RecipientCapability::to_bytes()` of the development fund.
    pub development_capability: Vec<u8>,
}

impl SplitIssuance {
    /// Build the reward outputs and openings for a block (template side) whose parent closes
    /// with `issued_before` atoms issued (`Ledger::total_issued()` at the parent). Zero shares get
    /// no note. Serials and blinding are derived from `seed` (unique per block, e.g. parent id).
    pub fn rewards_for(
        &self,
        height: u64,
        issued_before: u64,
        miner_capability: &[u8],
        seed: &[u8],
    ) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        if height == 0 {
            return Ok((vec![], vec![]));
        }
        let (miner, _staking, dev) = block_split(height, issued_before)?;
        self.rewards_with(height, miner, dev, miner_capability, seed)
    }

    /// As `rewards_for`, paying the miner and development shares of `budget` (the ledger's
    /// epoch-model budget, `Ledger::next_block_budget`). This is what a template must use: it
    /// equals `rewards_for` except near the issuance cap, where the epoch model reserves the
    /// open staking budgets first.
    pub fn rewards_for_budget(
        &self,
        height: u64,
        budget: &BlockBudget,
        miner_capability: &[u8],
        seed: &[u8],
    ) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        self.rewards_for_budget_with_fees(height, budget, 0, miner_capability, seed)
    }

    /// As `rewards_for_budget`, with the block's `fees` added to the miner note (fees go to the
    /// miner). `fees` must equal what the block's payments and stake transactions declare
    /// (`crate::block_fees`), or the ledger refuses the block.
    pub fn rewards_for_budget_with_fees(
        &self,
        height: u64,
        budget: &BlockBudget,
        fees: u64,
        miner_capability: &[u8],
        seed: &[u8],
    ) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        if height == 0 {
            return Ok((vec![], vec![]));
        }
        let miner = budget.miner().atomic().checked_add(fees).ok_or("miner reward overflow")?;
        self.rewards_with(height, miner, budget.development_maintenance().atomic(), miner_capability, seed)
    }

    fn rewards_with(&self, height: u64, miner: u64, dev: u64, miner_capability: &[u8], seed: &[u8]) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        let mut outputs = Vec::new();
        let mut openings = Vec::new();
        for (role, cap, amount) in [(RewardRole::Miner, miner_capability, miner), (RewardRole::Development, &self.development_capability[..], dev)] {
            if amount == 0 {
                continue;
            }
            let derive = |label: &[u8]| -> [u8; 32] {
                use sha3::{Digest, Sha3_256};
                let mut h = Sha3_256::new();
                h.update(b"z0.ledger.reward-note.v1");
                h.update(label);
                h.update([role as u8]);
                h.update(height.to_be_bytes());
                h.update(seed);
                h.finalize().into()
            };
            let o = RewardOpening { role, capability: cap.to_vec(), amount, serial: derive(b"serial"), blinding: derive(b"blinding") };
            outputs.push(o.commitment(self.chain_id, self.protocol_version)?);
            openings.push(o.to_bytes());
        }
        Ok((outputs, openings))
    }
}

impl RewardPolicy for SplitIssuance {
    /// The per-block model (`SupplyState`): unearned staking is released at once.
    fn check(&self, height: u64, issued_before: u64, _: &[u8; 64], outputs: &[Digest64], openings: &[Vec<u8>]) -> Result<u64, String> {
        if height == 0 {
            return self.check_shares(height, 0, 0, outputs, openings);
        }
        let (miner, _staking_budget, dev) = block_split(height, issued_before)?;
        self.check_shares(height, miner, dev, outputs, openings)
    }

    /// The epoch model the ledger uses: the miner and development shares of `budget`.
    fn check_fees(&self, budget: &BlockBudget, fees: u64, openings: &[Vec<u8>]) -> Result<(), String> {
        let expected = budget.miner().atomic().checked_add(fees).ok_or("miner reward overflow")?;
        let mut paid = 0u64;
        for raw in openings {
            let o = RewardOpening::from_bytes(raw)?;
            if o.role == RewardRole::Miner {
                paid = paid.checked_add(o.amount).ok_or("miner reward overflow")?;
            }
        }
        if paid != expected {
            return Err(format!("miner notes must add up to the share plus the block's fees: {expected} atoms, got {paid}"));
        }
        Ok(())
    }

    fn check_budget(&self, height: u64, _: u64, budget: &BlockBudget, _: &[u8; 64], outputs: &[Digest64], openings: &[Vec<u8>]) -> Result<u64, String> {
        self.check_shares(height, budget.miner().atomic(), budget.development_maintenance().atomic(), outputs, openings)
    }

    fn fixed_capability(&self, role: RewardRole, slot: u8) -> Option<Vec<u8>> {
        (role == RewardRole::Development && slot == 0).then(|| self.development_capability.clone())
    }
}

impl SplitIssuance {
    fn check_shares(&self, height: u64, miner: u64, dev: u64, outputs: &[Digest64], openings: &[Vec<u8>]) -> Result<u64, String> {
        if outputs.len() != openings.len() {
            return Err("every reward output needs its public opening".into());
        }
        if height == 0 {
            return if outputs.is_empty() { Ok(0) } else { Err("genesis has no rewards".into()) };
        }
        let (mut miners, mut devs) = (0, 0);
        for (c, raw) in outputs.iter().zip(openings) {
            let o = RewardOpening::from_bytes(raw)?;
            if o.commitment(self.chain_id, self.protocol_version)? != *c {
                return Err("reward output does not match its opening".into());
            }
            match o.role {
                RewardRole::Miner => {
                    miners += 1;
                    // Share plus the block's fees; `check_fees` enforces the exact amount once
                    // the fees are known. A zero amount is never a note.
                    if o.amount < miner || o.amount == 0 {
                        return Err(format!("miner reward must be at least {miner} atoms (share + fees), got {}", o.amount));
                    }
                }
                RewardRole::Development => {
                    devs += 1;
                    if dev == 0 {
                        return Err("no development reward is due (capped subsidy below 10 atoms)".into());
                    }
                    if o.amount != dev {
                        return Err(format!("development reward must be {dev} atoms, got {}", o.amount));
                    }
                    if o.capability != self.development_capability {
                        return Err("development reward must go to the development capability".into());
                    }
                }
                RewardRole::Staking => {
                    return Err("the coinbase never pays staking: staking is paid only by attestation claims (epoch model)".into())
                }
                RewardRole::Founder | RewardRole::LaunchReserve => {
                    return Err("founders' reward and premine exist only under emission v2".into())
                }
                RewardRole::Claim => return Err("a claim is not a reward note".into()),
            }
        }
        if miners > 1 || (miner > 0 && miners != 1) || devs != usize::from(dev > 0) {
            return Err("a block pays exactly one note per nonzero share (miner, development)".into());
        }
        // The coinbase issues no staking; the budget keeps the sum within the cap.
        Ok(miner + dev)
    }
}

/// Emission v2 (`z0_core::EmissionParams::main()`, its test variant; owner
/// decisions 2026-11-30): the 60/30/10 rule of [`SplitIssuance`] on the base subsidy, plus the
/// founders' reward and the genesis premine.
///
/// * Genesis (height 0, `Ledger::set_genesis_emission`): exactly one `LaunchReserve` note for
///   the premine to `launch_reserve`.
/// * Every later block, in this order: the `Miner` notes, then one note per nonzero share for
///   `Development` (to the development capability), `Founder` for founder 1, `Founder` for
///   founder 2 (each to its capability, exactly the founder's reward of that height). No
///   `Staking` and no `LaunchReserve` note.
/// * The miner notes: 1 to [`MAX_MINER_OUTPUTS`], to any capabilities on this chain, adding up
///   to exactly the miner share plus the block's fees. A block with several pays each at least
///   [`MIN_MINER_OUTPUT_ATOMS`], to distinct recipients, each named by its registered handle
///   (the ledger checks the form, `Ledger::expand_reward_openings`). The block producer chooses
///   the split, so a pool pays its miners in the block it finds.
///
/// Every amount comes from the ledger's epoch-model budget under the profile
/// (`EpochSupplyState::block_budget`), so premine, founders and base are clipped to the cap in
/// that order (`z0_core::BlockBudget`). The block issues `budget.coinbase_issued()`.
pub struct EmissionIssuance {
    /// Chain, protocol version and development capability (the base 60/30/10 rule).
    pub split: SplitIssuance,
    pub emission: &'static EmissionParams,
    /// `RecipientCapability::to_bytes()` of founder 1 and founder 2.
    pub founders: [Vec<u8>; 2],
    /// `RecipientCapability::to_bytes()` of the launch reserve (premine recipient).
    pub launch_reserve: Vec<u8>,
}

impl EmissionIssuance {
    /// The genesis notes: the premine to the launch reserve. `seed` must be fixed by the
    /// network's genesis values (the genesis header commitment), so every node rebuilds them.
    pub fn genesis_rewards(&self, seed: &[u8]) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        let premine = self.emission.genesis_premine(0).atomic();
        self.notes(0, &[(RewardRole::LaunchReserve, &self.launch_reserve, premine)], seed)
    }

    /// Template notes for a block at `height >= 1` with the ledger's `budget`
    /// (`Ledger::next_block_budget`) and the block's `fees` (to the miner).
    pub fn rewards_for_budget_with_fees(
        &self,
        height: u64,
        budget: &BlockBudget,
        fees: u64,
        miner_capability: &[u8],
        seed: &[u8],
    ) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        self.rewards_for_budget_with_payouts(height, budget, fees, miner_capability, &[], seed)
    }

    /// As `rewards_for_budget_with_fees`, with the miner amount (share plus `fees`) split: each
    /// `(capability, atoms)` of `payouts` gets a miner note of exactly that amount and
    /// `miner_capability` gets the remainder, first in the block. The remainder may be 0 (no
    /// note). The ledger accepts the split only on a note version 3 chain and only when every
    /// recipient is registered (`Ledger::compact_reward_openings` names them by handle).
    pub fn rewards_for_budget_with_payouts(
        &self,
        height: u64,
        budget: &BlockBudget,
        fees: u64,
        miner_capability: &[u8],
        payouts: &[(Vec<u8>, u64)],
        seed: &[u8],
    ) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        self.rewards_for_budget_with_credits(height, budget, fees, miner_capability, payouts, &[], seed)
    }

    /// As `rewards_for_budget_with_payouts`, with `credits` (handle, atoms) paid to reward
    /// accounts (`crate::accounts`) instead of notes. Their openings follow the note openings.
    /// The ledger takes them only on a chain with reward accounts.
    #[allow(clippy::too_many_arguments)]
    pub fn rewards_for_budget_with_credits(
        &self,
        height: u64,
        budget: &BlockBudget,
        fees: u64,
        miner_capability: &[u8],
        payouts: &[(Vec<u8>, u64)],
        credits: &[(z0_relation::RegistryHandle, u64)],
        seed: &[u8],
    ) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        if height == 0 {
            return self.genesis_rewards(seed);
        }
        let total = budget.miner().atomic().checked_add(fees).ok_or("miner reward overflow")?;
        let mut paid = 0u64;
        for atoms in payouts.iter().map(|(_, atoms)| atoms).chain(credits.iter().map(|(_, atoms)| atoms)) {
            paid = paid.checked_add(*atoms).ok_or("payouts overflow")?;
        }
        let rest = total.checked_sub(paid).ok_or_else(|| format!("payouts of {paid} atoms exceed the miner amount of {total} atoms"))?;
        let mut list: Vec<(RewardRole, &[u8], u64)> = Vec::with_capacity(payouts.len() + 4);
        list.push((RewardRole::Miner, miner_capability, rest));
        list.extend(payouts.iter().map(|(cap, atoms)| (RewardRole::Miner, cap.as_slice(), *atoms)));
        if !payouts.is_empty() || !credits.is_empty() {
            let miners: Vec<RewardOpening> = list
                .iter()
                .filter(|(_, _, atoms)| *atoms > 0)
                .map(|(role, cap, atoms)| RewardOpening { role: *role, capability: cap.to_vec(), amount: *atoms, serial: [0; 32], blinding: [0; 32] })
                .collect();
            if payouts.iter().any(|(_, atoms)| *atoms == 0) {
                return Err("a payout of 0 atoms".into());
            }
            check_miner_outputs(&miners, credits, budget.miner().atomic(), &self.split.chain_id)?;
        }
        let [f1, f2] = budget.founders();
        list.push((RewardRole::Development, &self.split.development_capability, budget.development_maintenance().atomic()));
        list.push((RewardRole::Founder, &self.founders[0], f1.atomic()));
        list.push((RewardRole::Founder, &self.founders[1], f2.atomic()));
        let (outputs, mut openings) = self.notes(height, &list, seed)?;
        openings.extend(credits.iter().map(|(handle, amount)| CompactRewardOpening::Credit { handle: *handle, amount: *amount }.to_bytes()));
        Ok((outputs, openings))
    }

    fn notes(&self, height: u64, list: &[(RewardRole, &[u8], u64)], seed: &[u8]) -> Result<(Vec<Digest64>, Vec<Vec<u8>>), String> {
        let mut outputs = Vec::new();
        let mut openings = Vec::new();
        let mut founder_slot = 0u8;
        let mut miner_index = 0u32;
        for (role, cap, amount) in list {
            let slot = if *role == RewardRole::Founder {
                founder_slot += 1;
                Some(founder_slot)
            } else {
                None
            };
            // The first miner entry derives as it always did; later ones add their position.
            let payout = if *role == RewardRole::Miner {
                miner_index += 1;
                (miner_index > 1).then_some(miner_index - 1)
            } else {
                None
            };
            if *amount == 0 {
                continue;
            }
            // Miner and development notes derive exactly like `SplitIssuance`; founders add
            // their slot (both have role 3).
            let derive = |label: &[u8]| -> [u8; 32] {
                use sha3::{Digest, Sha3_256};
                let mut h = Sha3_256::new();
                h.update(b"z0.ledger.reward-note.v1");
                h.update(label);
                h.update([*role as u8]);
                if let Some(s) = slot {
                    h.update([s]);
                }
                if let Some(i) = payout {
                    h.update(b"payout");
                    h.update(i.to_be_bytes());
                }
                h.update(height.to_be_bytes());
                h.update(seed);
                h.finalize().into()
            };
            let o = RewardOpening { role: *role, capability: cap.to_vec(), amount: *amount, serial: derive(b"serial"), blinding: derive(b"blinding") };
            outputs.push(o.commitment(self.split.chain_id, self.split.protocol_version)?);
            openings.push(o.to_bytes());
        }
        Ok((outputs, openings))
    }

    fn check_notes(
        &self,
        height: u64,
        budget: &BlockBudget,
        outputs: &[Digest64],
        openings: &[Vec<u8>],
        credits: &[(z0_relation::RegistryHandle, u64)],
    ) -> Result<u64, String> {
        if outputs.len() != openings.len() {
            return Err("every reward output needs its public opening".into());
        }
        let mut parsed = Vec::with_capacity(openings.len());
        for (c, raw) in outputs.iter().zip(openings) {
            let o = RewardOpening::from_bytes(raw)?;
            if o.commitment(self.split.chain_id, self.split.protocol_version)? != *c {
                return Err("reward output does not match its opening".into());
            }
            parsed.push(o);
        }
        // The miner notes come first. The rest is fixed: (role, capability, exact amount).
        let mut expected: Vec<(RewardRole, &[u8], u64)> = Vec::new();
        let miners = if height == 0 {
            if !credits.is_empty() {
                return Err("the genesis block pays no credits".into());
            }
            expected.push((RewardRole::LaunchReserve, &self.launch_reserve, budget.premine().atomic()));
            0
        } else {
            let miners = parsed.iter().take_while(|o| o.role == RewardRole::Miner).count();
            check_miner_outputs(&parsed[..miners], credits, budget.miner().atomic(), &self.split.chain_id)?;
            expected.push((RewardRole::Development, &self.split.development_capability, budget.development_maintenance().atomic()));
            let [f1, f2] = budget.founders();
            expected.push((RewardRole::Founder, &self.founders[0], f1.atomic()));
            expected.push((RewardRole::Founder, &self.founders[1], f2.atomic()));
            miners
        };
        expected.retain(|(_, _, amount)| *amount > 0);
        let fixed = &parsed[miners..];
        if fixed.len() != expected.len() {
            return Err(format!(
                "after the miner notes a block pays one note per nonzero share in the order development, founder 1, founder 2 (genesis: the premine); expected {} notes, got {}",
                expected.len(),
                fixed.len()
            ));
        }
        for (o, (role, cap, amount)) in fixed.iter().zip(&expected) {
            if o.role != *role {
                return Err(format!("reward note {:?} where {:?} is due", o.role, role));
            }
            if o.amount != *amount {
                return Err(format!("{role:?} reward must be {amount} atoms, got {}", o.amount));
            }
            if o.capability != *cap {
                return Err(format!("{role:?} reward must go to its configured capability"));
            }
        }
        Ok(budget.coinbase_issued().atomic())
    }
}

/// Serial of the note a template pays to its `payout` (the first miner entry, which carries no
/// payout index) in a block at `height` built with `seed` (the node uses the parent block id).
/// The `payouts` entries have other serials, so this tells the pool's own note apart.
pub fn pool_note_serial(height: u64, seed: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"z0.ledger.reward-note.v1");
    h.update(b"serial");
    h.update([RewardRole::Miner as u8]);
    h.update(height.to_be_bytes());
    h.update(seed);
    h.finalize().into()
}

/// The miner notes of one block against the miner `share` of its budget: at most
/// [`MAX_MINER_OUTPUTS`], none of amount 0, distinct recipients and at least
/// [`MIN_MINER_OUTPUT_ATOMS`] each when there are several, and a sum of at least `share`.
/// `check_fees` requires the sum to be exactly the share plus the block's fees. A share of 0
/// needs no note; fees alone may still make one.
#[cfg(test)]
fn check_miner_notes(miners: &[RewardOpening], share: u64) -> Result<(), String> {
    check_miner_outputs(miners, &[], share, &[0; 32])
}

/// As the rules above for a block that pays miner notes and `credits` (handle, atoms): the
/// minimum holds for every note and credit when there are several in all, a credit's handle is
/// not the handle of a note's recipient or of another credit, and notes and credits together
/// add up to at least `share`.
fn check_miner_outputs(miners: &[RewardOpening], credits: &[(z0_relation::RegistryHandle, u64)], share: u64, chain_id: &[u8; 32]) -> Result<(), String> {
    if miners.len() > MAX_MINER_OUTPUTS {
        return Err(format!("a block pays at most {MAX_MINER_OUTPUTS} miner notes, got {}", miners.len()));
    }
    let several = miners.len() + credits.len() > 1;
    let mut sum = 0u64;
    for amount in miners.iter().map(|o| o.amount).chain(credits.iter().map(|(_, atoms)| *atoms)) {
        if amount == 0 {
            return Err("a miner note of 0 atoms".into());
        }
        if several && amount < MIN_MINER_OUTPUT_ATOMS {
            return Err(format!("each of several miner notes must be at least {MIN_MINER_OUTPUT_ATOMS} atoms, got {amount}"));
        }
        sum = sum.checked_add(amount).ok_or("miner reward overflow")?;
    }
    if sum < share {
        return Err(format!("miner notes must add up to at least {share} atoms (share + fees), got {sum}"));
    }
    if miners.len() > 1 {
        let mut seen = std::collections::HashSet::with_capacity(miners.len());
        if !miners.iter().all(|o| seen.insert(o.capability.as_slice())) {
            return Err("two miner notes of one block pay the same recipient".into());
        }
    }
    if !credits.is_empty() {
        let mut seen: std::collections::HashSet<z0_relation::RegistryHandle> =
            miners.iter().map(|o| z0_relation::registry_handle(chain_id, &o.capability)).collect();
        if !credits.iter().all(|(handle, _)| seen.insert(*handle)) {
            return Err("two miner notes of one block pay the same recipient".into());
        }
    }
    Ok(())
}

impl RewardPolicy for EmissionIssuance {
    /// The per-block model under this profile (tests); the ledger calls `check_budget`.
    fn check(&self, height: u64, issued_before: u64, _: &[u8; 64], outputs: &[Digest64], openings: &[Vec<u8>]) -> Result<u64, String> {
        let supply = SupplyState::new(Amount::from_atomic(issued_before), Amount::ZERO).map_err(|e| format!("issued supply: {e:?}"))?;
        self.check_notes(height, &supply.block_budget_for(self.emission, height), outputs, openings, &[])
    }

    fn check_budget(&self, height: u64, _: u64, budget: &BlockBudget, _: &[u8; 64], outputs: &[Digest64], openings: &[Vec<u8>]) -> Result<u64, String> {
        self.check_notes(height, budget, outputs, openings, &[])
    }

    fn check_budget_with_credits(
        &self,
        height: u64,
        _: u64,
        budget: &BlockBudget,
        _: &[u8; 64],
        outputs: &[Digest64],
        openings: &[Vec<u8>],
        credits: &[(z0_relation::RegistryHandle, u64)],
    ) -> Result<u64, String> {
        self.check_notes(height, budget, outputs, openings, credits)
    }

    fn check_fees_with_credits(&self, budget: &BlockBudget, fees: u64, openings: &[Vec<u8>], credits: u64) -> Result<(), String> {
        let expected = budget.miner().atomic().checked_add(fees).ok_or("miner reward overflow")?;
        let mut paid = credits;
        for raw in openings {
            let o = RewardOpening::from_bytes(raw)?;
            if o.role == RewardRole::Miner {
                paid = paid.checked_add(o.amount).ok_or("miner reward overflow")?;
            }
        }
        if paid != expected {
            return Err(format!("miner notes and credits must add up to the share plus the block's fees: {expected} atoms, got {paid}"));
        }
        Ok(())
    }

    /// Fees go to the miner, exactly as under the dev rule.
    fn check_fees(&self, budget: &BlockBudget, fees: u64, openings: &[Vec<u8>]) -> Result<(), String> {
        self.split.check_fees(budget, fees, openings)
    }

    fn fixed_capability(&self, role: RewardRole, slot: u8) -> Option<Vec<u8>> {
        match (role, slot) {
            (RewardRole::Development, 0) => Some(self.split.development_capability.clone()),
            (RewardRole::Founder, 1) => Some(self.founders[0].clone()),
            (RewardRole::Founder, 2) => Some(self.founders[1].clone()),
            (RewardRole::LaunchReserve, 0) => Some(self.launch_reserve.clone()),
            _ => None,
        }
    }

    fn splits_miner_reward(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_openings_round_trip_and_are_strict() {
        let implied = CompactRewardOpening::Implied { role: RewardRole::Founder, slot: 2, amount: 7, serial: [1; 32], blinding: [2; 32] };
        let by_handle = CompactRewardOpening::ByHandle { handle: [9; 32], amount: 8, serial: [3; 32], blinding: [4; 32] };
        assert_eq!((implied.to_bytes().len(), by_handle.to_bytes().len()), (IMPLIED_REWARD_OPENING_BYTES, HANDLE_REWARD_OPENING_BYTES));
        for o in [&implied, &by_handle] {
            let b = o.to_bytes();
            assert_eq!(&CompactRewardOpening::from_bytes(&b).unwrap(), o);
            assert!(CompactRewardOpening::from_bytes(&b[..b.len() - 1]).is_err());
            assert!(CompactRewardOpening::from_bytes(&[b.clone(), vec![0]].concat()).is_err());
            // The full form does not parse them: a version 2 chain refuses the compact forms.
            assert!(RewardOpening::from_bytes(&b).is_err());
        }
        let mut other_role = by_handle.to_bytes();
        other_role[1] = RewardRole::Development as u8;
        assert!(CompactRewardOpening::from_bytes(&other_role).is_err());
        let mut bad_role = implied.to_bytes();
        bad_role[1] = 9;
        assert!(CompactRewardOpening::from_bytes(&bad_role).is_err());
        let full = RewardOpening { role: RewardRole::Miner, capability: vec![5; 40], amount: 1, serial: [6; 32], blinding: [7; 32] };
        assert_eq!(CompactRewardOpening::from_bytes(&full.to_bytes()).unwrap(), CompactRewardOpening::Full(full));
    }
    use z0_crypto::{AuthorizationKey, RecipientKey};
    use z0_relation::NullifierSecret;

    const CHAIN: [u8; 32] = [7; 32];

    fn capability() -> Vec<u8> {
        let owner = AuthorizationKey::generate().unwrap();
        let kem = RecipientKey::generate().unwrap();
        let secret = NullifierSecret::generate().unwrap();
        RecipientCapability::new(CHAIN, &owner.public_key(), &kem.public_key(), &secret).unwrap().to_bytes()
    }

    fn rule() -> SplitIssuance {
        SplitIssuance { chain_id: CHAIN, protocol_version: 1, development_capability: capability() }
    }

    /// Re-encode one opening with a change and recompute its commitment, so only the rule
    /// (not the commitment check) can reject it.
    fn forged(r: &SplitIssuance, raw: &[u8], change: impl Fn(&mut RewardOpening)) -> (Digest64, Vec<u8>) {
        let mut o = RewardOpening::from_bytes(raw).unwrap();
        change(&mut o);
        (o.commitment(r.chain_id, r.protocol_version).unwrap(), o.to_bytes())
    }

    #[test]
    fn template_rewards_are_60_percent_miner_10_percent_development_no_staking() {
        let r = rule();
        let miner = capability();
        let (outs, opens) = r.rewards_for(1, 0, &miner, b"tip").unwrap();
        r.check(1, 0, &[0; 64], &outs, &opens).unwrap();
        let a: Vec<RewardOpening> = opens.iter().map(|b| RewardOpening::from_bytes(b).unwrap()).collect();
        assert_eq!((a[0].role, a[0].amount), (RewardRole::Miner, 960_000_000));
        assert_eq!((a[1].role, a[1].amount), (RewardRole::Development, 160_000_000));
        assert_eq!(a[0].capability, miner);
        assert_eq!(block_split(1, 0).unwrap(), (960_000_000, 480_000_000, 160_000_000));
        // Later periods follow the z0-core schedule.
        let (m, s, d) = block_split(21_901, 0).unwrap();
        assert_eq!(m + s + d, 1_577_061_117);
        assert_eq!(r.check(0, 0, &[0; 64], &[], &[]), Ok(0));
    }

    #[test]
    fn every_way_to_overpay_or_misdirect_is_refused() {
        let r = rule();
        let (outs, opens) = r.rewards_for(5, 0, &capability(), b"tip").unwrap();
        // The ledger runs both checks: `check` (shares) and, after staging, `check_fees` (here a
        // block without fees). Overpaying the miner is caught by the fee check.
        let budget = SupplyState::genesis().block_budget(5);
        let reject = |o: Vec<Digest64>, p: Vec<Vec<u8>>| {
            assert!(r.check(5, 0, &[0; 64], &o, &p).is_err() || r.check_fees(&budget, 0, &p).is_err())
        };

        // Miner takes one atom more.
        let (c, b) = forged(&r, &opens[0], |o| o.amount += 1);
        reject(vec![c, outs[1]], vec![b, opens[1].clone()]);
        // Development share goes to someone else.
        let (c, b) = forged(&r, &opens[1], |o| o.capability = capability());
        reject(vec![outs[0], c], vec![opens[0].clone(), b]);
        // Development output dropped.
        reject(vec![outs[0]], vec![opens[0].clone()]);
        // A second miner output.
        reject(vec![outs[0], outs[0], outs[1]], vec![opens[0].clone(), opens[0].clone(), opens[1].clone()]);
        // A staking output (not enabled yet), even within the 30% budget.
        let (c, b) = forged(&r, &opens[0], |o| {
            o.role = RewardRole::Staking;
            o.amount = 1;
        });
        reject(vec![outs[0], outs[1], c], vec![opens[0].clone(), opens[1].clone(), b]);
        // Output that does not match its opening.
        reject(vec![[9; 64], outs[1]], opens.clone());
        // Missing openings.
        reject(outs.clone(), vec![opens[0].clone()]);
        // Wrong height: amounts are for height 5's period only if unchanged, so use a later period.
        assert!(r.check(21_901, 0, &[0; 64], &outs, &opens).is_err());
    }

    #[test]
    fn fees_go_to_the_miner_exactly() {
        let r = rule();
        let miner = capability();
        let budget = SupplyState::genesis().block_budget(7);
        let fees = 12_345u64;
        let (outs, opens) = r.rewards_for_budget_with_fees(7, &budget, fees, &miner, b"tip").unwrap();
        // Shares are fine and the miner note carries share + fees.
        assert_eq!(r.check(7, 0, &[0; 64], &outs, &opens), Ok(budget.miner().atomic() + budget.development_maintenance().atomic()));
        r.check_fees(&budget, fees, &opens).unwrap();
        let m = RewardOpening::from_bytes(&opens[0]).unwrap();
        assert_eq!((m.role, m.amount), (RewardRole::Miner, budget.miner().atomic() + fees));
        // Fees are not issuance: `check` reports only the shares.
        // Claiming more or fewer fees than the block carries is refused.
        assert!(r.check_fees(&budget, fees + 1, &opens).is_err());
        assert!(r.check_fees(&budget, fees - 1, &opens).is_err());
        assert!(r.check_fees(&budget, 0, &opens).is_err());
        // A miner note below the share is refused even with fees.
        let (c, b) = forged(&r, &opens[0], |o| o.amount = budget.miner().atomic() - 1);
        assert!(r.check(7, 0, &[0; 64], &[c, outs[1]], &[b, opens[1].clone()]).is_err());
        // Without fees, the template is the plain share (unchanged behaviour).
        let (_, plain) = r.rewards_for_budget(7, &budget, &miner, b"tip").unwrap();
        r.check_fees(&budget, 0, &plain).unwrap();
    }

    #[test]
    fn several_miner_notes_have_a_minimum_and_one_note_has_none() {
        let note = |n: u16, amount| RewardOpening { role: RewardRole::Miner, capability: n.to_be_bytes().repeat(4), amount, serial: [0; 32], blinding: [0; 32] };
        // The tail of the emission: a share below the minimum is still one note.
        check_miner_notes(&[note(1, 5)], 5).unwrap();
        check_miner_notes(&[], 0).unwrap();
        assert!(check_miner_notes(&[], 1).is_err());
        assert!(check_miner_notes(&[note(1, 4)], 5).is_err());
        assert!(check_miner_notes(&[note(1, 5), note(2, MIN_MINER_OUTPUT_ATOMS)], 5).is_err());
        check_miner_notes(&[note(1, MIN_MINER_OUTPUT_ATOMS), note(2, MIN_MINER_OUTPUT_ATOMS)], 5).unwrap();
        // Fees alone make a note when the share is 0.
        check_miner_notes(&[note(1, 3)], 0).unwrap();
        let full: Vec<_> = (0..MAX_MINER_OUTPUTS as u16).map(|n| note(n, MIN_MINER_OUTPUT_ATOMS)).collect();
        check_miner_notes(&full, 0).unwrap();
        let over: Vec<_> = (0..=MAX_MINER_OUTPUTS as u16).map(|n| note(n, MIN_MINER_OUTPUT_ATOMS)).collect();
        assert!(check_miner_notes(&over, 0).is_err());
    }

    #[test]
    fn credit_and_claim_openings_round_trip_and_are_strict() {
        use CompactRewardOpening as C;
        let credit = C::Credit { handle: [7; 32], amount: 12_345 };
        let claim = C::Claim { handle: [8; 32], amount: 99, serial: [1; 32], blinding: [2; 32] };
        for (o, len) in [(&credit, CREDIT_OPENING_BYTES), (&claim, CLAIM_OPENING_BYTES)] {
            let b = o.to_bytes();
            assert_eq!(b.len(), len);
            assert_eq!(&C::from_bytes(&b).unwrap(), o);
            assert!(C::from_bytes(&b[..len - 1]).is_err());
            assert!(C::from_bytes(&[b.clone(), vec![0]].concat()).is_err());
            // Not a full opening either: an old chain refuses the bytes.
            assert!(RewardOpening::from_bytes(&b).is_err());
        }
        assert_eq!(credit.to_bytes()[0], 5);
        assert_eq!(claim.to_bytes()[0], 6);
    }

    #[test]
    fn opening_encoding_is_strict() {
        let r = rule();
        let (_, opens) = r.rewards_for(1, 0, &capability(), b"x").unwrap();
        let o = RewardOpening::from_bytes(&opens[0]).unwrap();
        assert_eq!(o.to_bytes(), opens[0]);
        let mut long = opens[0].clone();
        long.push(0);
        assert!(RewardOpening::from_bytes(&long).is_err());
        let mut v = opens[0].clone();
        v[0] = 2;
        assert!(RewardOpening::from_bytes(&v).is_err());
        let mut role = opens[0].clone();
        role[1] = 9;
        assert!(RewardOpening::from_bytes(&role).is_err());
        // A capability for another chain is refused when the commitment is rebuilt.
        let mut other = o.clone();
        other.capability = {
            let owner = AuthorizationKey::generate().unwrap();
            let kem = RecipientKey::generate().unwrap();
            RecipientCapability::new([8; 32], &owner.public_key(), &kem.public_key(), &NullifierSecret::generate().unwrap()).unwrap().to_bytes()
        };
        assert!(other.commitment(CHAIN, 1).is_err());
    }
}

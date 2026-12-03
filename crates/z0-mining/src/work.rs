//! Child work policy (docs/child-work-policy.md): integer ASERT, upper-median-of-11 timestamp
//! rule, local future quarantine and the work score.
//!
//! Multi-family: every proof family runs its own
//! ASERT, anchored at its first block and counting only its own blocks against the chain parent's
//! time. Each block of a family adds `block_spacing` x (active families) to that family's ideal
//! schedule, where a family is active when it produced a block among the last [`ACTIVE_WINDOW`]
//! blocks (the mining family always counts). The combined chain therefore keeps one block per
//! `block_spacing` (main and test 30 s, dev 60 s) with one, two or three families mining. A family
//! that stops mining gets easier as chain time passes and can restart, while the others keep the
//! chain live; once it has been silent for [`ACTIVE_WINDOW`] blocks the others space for one fewer.
//! When it comes back after that, its schedule absorbs the time away: the block after the
//! returning one is judged at about the target the family left with, so there is no catch-up
//! burst.

use crate::big::U320;
use crate::parents::ProofFamily;
use crate::treasury::TreasuryParams;

pub const SPACING: u64 = 60;
/// ASERT half-life of networks that do not set one (dev networks without a profile): 2 days.
pub const HALF_LIFE: u64 = 172_800;
/// ASERT half-life of main and test (genesis value): 6 hours. Simulated in
/// `tests/asert_half_life.rs` against 1 h, 12 h and 2 d.
pub const MAINNET_HALF_LIFE: u64 = 21_600;
pub const RADIX: i128 = 65_536;
pub const MEDIAN_WINDOW: usize = 11;
/// Seconds a header time may run ahead of local UTC on networks that do not set one (dev), and
/// the limit of relayed parent-chain headers over the z0 header time on every network (the
/// parent chains themselves allow 2 hours).
pub const FUTURE_LIMIT: u64 = 7_200;
/// Seconds a z0 header time may run ahead of local UTC on main and test (genesis value): 15
/// minutes. A block stamped that far ahead eases the next target by 2^(900 / half-life),
/// about 2.9 % at 6 hours.
pub const MAINNET_FUTURE_LIMIT: u64 = 900;
pub const MAX_FAMILIES: usize = 3;
/// Blocks over which a family counts as active for the spacing rule.
pub const ACTIVE_WINDOW: u64 = 2_880;

/// One proof family's target schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyParams {
    pub family: ProofFamily,
    /// Expected target of this family's first block (its ASERT anchor).
    pub initial_target: U320,
    /// Easiest admissible target L, with 1 <= initial_target <= L < 2^256.
    pub easiest_target: U320,
}

/// Authenticated network descriptor values. None of these are selected for production.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkParams {
    /// Genesis timestamp; it is also every family's ASERT anchor parent time.
    pub genesis_time: u64,
    /// Active proof families; the header's `family` byte indexes this list.
    pub families: Vec<FamilyParams>,
    /// Merged-mining chain identifier (AuxPoW). Provisional.
    pub aux_chain_id: u32,
    /// Combined target block time in seconds: [`SPACING`] (60 s) on the dev, 30 s on the
    /// main and test profiles (emission v2, `EmissionParams::block_target_seconds`).
    /// Each family aims at `block_spacing x active families` (90 s with three at 30 s).
    pub block_spacing: u64,
    /// ASERT half-life in seconds (genesis value): [`HALF_LIFE`] on dev networks without a
    /// profile, [`MAINNET_HALF_LIFE`] on main and test.
    pub half_life: u64,
    /// Seconds a header time may run ahead of local UTC before the block is deferred:
    /// [`FUTURE_LIMIT`] on dev networks without a profile, [`MAINNET_FUTURE_LIMIT`] on main and
    /// test.
    pub future_limit: u64,
    /// External-revenue treasury rule (SOAP: 100% of the parent miner revenue, see `treasury`).
    pub treasury: TreasuryParams,
}

impl WorkParams {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.treasury.validate()?;
        if self.families.is_empty() || self.families.len() > MAX_FAMILIES {
            return Err("require 1..=3 proof families");
        }
        if self.block_spacing == 0 || self.block_spacing > 3600 {
            return Err("block spacing must be 1..=3600 seconds");
        }
        if self.half_life < 3_600 || self.half_life > 604_800 {
            return Err("ASERT half-life must be 1 hour to 7 days");
        }
        if self.future_limit < 60 || self.future_limit > FUTURE_LIMIT {
            return Err("future time limit must be 60 to 7200 seconds");
        }
        for (i, f) in self.families.iter().enumerate() {
            if self.families[..i].iter().any(|g| g.family == f.family) {
                return Err("duplicate proof family");
            }
            if !f.family.implemented() {
                return Err("proof family not implemented");
            }
            if f.initial_target.is_zero()
                || f.initial_target > f.easiest_target
                || f.easiest_target.to_le_bytes().is_none()
            {
                return Err("require 1 <= initial target <= easiest target < 2^256");
            }
        }
        Ok(())
    }

    /// Largest per-family spacing: the block spacing times the configured families (dev:
    /// 60 s x 3 = 180 s; main and test: 30 s x 3 = 90 s). The spacing in force depends on the
    /// families active at the parent ([`family_spacing_at`]).
    pub fn family_spacing(&self) -> u64 {
        self.block_spacing * self.families.len() as u64
    }
}

/// The exact ASERT rule of child-work-policy.md for anchor target `anchor_target`,
/// `d_t = t_parent - t_anchor_parent` (signed) and `d_h = h_parent - h_anchor`.
pub fn asert(anchor_target: U320, d_t: i128, d_h: u64, spacing: u64, half_life: u64, limit: U320) -> U320 {
    let n = (d_t - spacing as i128 * (d_h as i128 + 1)) * RADIX;
    let e = n / half_life as i128; // truncation toward zero
    let k = e.div_euclid(RADIX); // floor
    let f = e.rem_euclid(RADIX) as u128; // 0 <= f < R
    let poly = (195_766_423_245_049u128 * f + 971_821_376u128 * f * f + 5_127u128 * f * f * f + (1u128 << 47)) >> 48;
    let factor = RADIX as u64 + poly as u64;
    let p = anchor_target.checked_mul_u64(factor).expect("256-bit target times a 17-bit factor fits 320 bits");
    let s = k - 16;
    let result = if s >= 0 {
        if p.bits() as i128 + s > 256 {
            return limit;
        }
        p.checked_shl(s as u32).expect("bounded by the check above")
    } else {
        let right = -s;
        if right >= p.bits() as i128 {
            U320::ZERO
        } else {
            p.shr_floor(right as u32)
        }
    };
    let result = if result.is_zero() { U320::ONE } else { result };
    result.min(limit)
}

/// One family's schedule in a block's ancestry (that block inclusive). Derived from headers only,
/// so it is deterministic and follows reorganizations with the header tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FamilyState {
    /// Blocks of this family.
    pub blocks: u64,
    /// Height of the family's latest block (meaningful when `blocks > 0`).
    pub last_height: u64,
    /// Parent time of the family's latest block.
    pub last_time: u64,
    /// Parent time of the family's first block: its ASERT anchor time.
    pub anchor_time: u64,
    /// Scheduled seconds of the family's blocks: the sum of the spacing in force at each.
    pub scheduled: u64,
}

impl FamilyState {
    /// The state after a block of this family with parent (`parent_height`, `parent_time`) and
    /// `spacing` (from [`family_spacing_at`] at that parent).
    pub fn after_block(self, parent_height: u64, parent_time: u64, spacing: u64) -> Self {
        let away = if self.blocks > 0 && parent_height + 1 - self.last_height > ACTIVE_WINDOW { parent_time.saturating_sub(self.last_time) } else { 0 };
        Self {
            blocks: self.blocks + 1,
            last_height: parent_height + 1,
            last_time: parent_time,
            anchor_time: if self.blocks == 0 { parent_time } else { self.anchor_time },
            scheduled: self.scheduled + spacing + away,
        }
    }
}

/// Families that produced a block among the last [`ACTIVE_WINDOW`] blocks up to the parent at
/// `parent_height`, plus `family` itself (the family mining the next block counts as active).
/// Always 1..=families.
pub fn active_families(states: &[FamilyState], parent_height: u64, family: usize) -> u64 {
    states
        .iter()
        .enumerate()
        .filter(|(i, s)| *i == family || (s.blocks > 0 && parent_height - s.last_height < ACTIVE_WINDOW))
        .count() as u64
}

/// Spacing for the next block of `family`: the combined spacing times the active families
/// (main and test: 30 s with one family, 60 s with two, 90 s with three), so the chain keeps
/// one block per `block_spacing` overall however many families mine.
pub fn family_spacing_at(p: &WorkParams, states: &[FamilyState], parent_height: u64, family: usize) -> u64 {
    p.block_spacing * active_families(states, parent_height, family)
}

/// Expected target for the next block of family index `family`, when the chain parent has time
/// `parent_time` and `states` is the parent's family schedule. ASERT anchored at the family's
/// first block (target `initial_target`), with the ideal schedule `scheduled` accumulated block
/// by block. A change in the number of active families only changes the next increments, so a
/// target never jumps: one block moves it by at most 2^(90/half_life) (main/test).
pub fn expected_target(p: &WorkParams, family: usize, states: &[FamilyState], parent_time: u64) -> U320 {
    let f = &p.families[family];
    let s = &states[family];
    if s.blocks == 0 {
        return f.initial_target;
    }
    // asert(d_t, d_h, spacing) uses d_t - spacing * (d_h + 1); spacing 0 gives d_t itself.
    let d_t = parent_time as i128 - s.anchor_time as i128 - s.scheduled as i128;
    asert(f.initial_target, d_t, 0, 0, p.half_life, f.easiest_target)
}

/// Upper median of the given (at most 11) predecessor times: sorted element floor(count/2).
pub fn median_time(times: &[u64]) -> u64 {
    assert!(!times.is_empty() && times.len() <= MEDIAN_WINDOW);
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeCheck {
    Ok,
    /// Consensus-invalid: not strictly after the median of past times.
    NotAfterMedian,
    /// Local quarantine (not invalid): more than `future_limit` seconds ahead of the local UTC
    /// reading (`WorkParams::future_limit`).
    Deferred,
}

pub fn check_time(candidate: u64, predecessor_times: &[u64], local_utc: u64, future_limit: u64) -> TimeCheck {
    if candidate <= median_time(predecessor_times) {
        return TimeCheck::NotAfterMedian;
    }
    if candidate > local_utc.saturating_add(future_limit) {
        return TimeCheck::Deferred;
    }
    TimeCheck::Ok
}

/// work(T) = floor(2^256 / (T + 1)).
pub fn work(target: U320) -> U320 {
    U320::pow2(256).div_floor(target.checked_add(U320::ONE).expect("target < 2^256"))
}

/// Multi-family chain score: the product over families of
/// (base_f + W_f). W_f is the family's cumulative work and base_f = work(initial_target_f), which
/// keeps a family with no blocks yet from zeroing the product. Ordering by the product equals
/// ordering by the geometric mean (Myriad-style). With one family it orders exactly like
/// cumulative work.
///
/// Consequence: the score grows by roughly the sum over families of dW_f / W_f. A one-family
/// attacker must out-produce the honest chain's normalized growth in BOTH families, i.e. needs
/// about n times the honest hashrate of that one family (n = number of families), not merely a
/// majority of it.
pub fn chain_score(per_family_work: &[U320], bases: &[U320]) -> Vec<u64> {
    let mut acc = vec![1u64];
    for (w, b) in per_family_work.iter().zip(bases) {
        acc = mul_wide(&acc, &w.checked_add(*b).expect("work sums stay below 2^320").limbs());
    }
    while acc.len() > 1 && *acc.last().unwrap() == 0 {
        acc.pop();
    }
    acc
}

/// Compare two `chain_score` results.
pub fn cmp_score(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn mul_wide(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &y) in b.iter().enumerate() {
            let t = out[i + j] as u128 + x as u128 * y as u128 + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
    out
}

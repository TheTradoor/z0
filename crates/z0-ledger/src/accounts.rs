//! Reward accounts: miner rewards kept as public credits and claimed as one note.
//!
//! A block of a chain with reward accounts (`Ledger::set_reward_accounts`) may pay part of its
//! miner amount as credits (`issuance::CompactRewardOpening::Credit`): `(handle, atoms)` with
//! no note. The ledger keeps them per handle and height. A claim
//! (`CompactRewardOpening::Claim`) turns every credit of a handle that is at least
//! `maturity_blocks` old into one note to the handle's registered capability and removes them.
//! Nothing is proven, because amount and recipient are public; a claim needs no signature,
//! because the recipient is fixed by the credit.
//!
//! Invariant, at every height: credited = claimed + outstanding.

use std::collections::{BTreeMap, HashMap, HashSet};

use z0_relation::{Digest64, RegistryHandle};

/// Most credits in one block.
pub const MAX_BLOCK_CREDITS: usize = 256;
/// Most claims in one block.
pub const MAX_BLOCK_CLAIMS: usize = 16;

/// Reward account rules of a chain. Set once, before any block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewardAccountParams {
    /// A credit of height `h` can be claimed in a block of height `h + maturity_blocks` or
    /// later: the boundary a reward note has before it can be spent.
    pub maturity_blocks: u64,
}

impl RewardAccountParams {
    pub(crate) fn encode(&self) -> Vec<u8> {
        [&b"z0.ledger.reward-accounts.v1"[..], &self.maturity_blocks.to_be_bytes()].concat()
    }
}

/// Why a block's credits or claims are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountReject {
    TooManyCredits,
    TooManyClaims,
    /// A credit of 0 atoms.
    ZeroCredit,
    /// Two credits of one block name the same handle.
    RepeatedCredit(RegistryHandle),
    /// Two claims of one block name the same handle.
    RepeatedClaim(RegistryHandle),
    /// The claim's amount is not the sum of the handle's mature credits, or that sum is 0.
    ClaimAmount { handle: RegistryHandle, mature: u64, claimed: u64 },
    Overflow,
}

#[derive(Default)]
pub(crate) struct AccountState {
    /// handle -> credit height -> atoms.
    credits: HashMap<RegistryHandle, BTreeMap<u64, u64>>,
    credited: u64,
    claimed: u64,
    /// Running digest over every block that credited or claimed.
    acc: Digest64Bytes,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Digest64Bytes(Digest64);

impl Default for Digest64Bytes {
    fn default() -> Self {
        Self([0; 64])
    }
}

/// A block's credits and claims, checked against the parent state.
#[derive(Default)]
pub(crate) struct AccountStage {
    credits: Vec<(RegistryHandle, u64)>,
    claims: Vec<(RegistryHandle, u64)>,
}

pub(crate) struct AccountUndo {
    acc: Digest64Bytes,
    credits: Vec<(RegistryHandle, u64)>,
    /// What each claim removed.
    claims: Vec<(RegistryHandle, Vec<(u64, u64)>)>,
}

impl AccountStage {
    pub(crate) fn is_empty(&self) -> bool {
        self.credits.is_empty() && self.claims.is_empty()
    }
}

impl AccountState {
    /// Atoms credited and not claimed.
    pub(crate) fn outstanding(&self) -> u64 {
        self.credited - self.claimed
    }

    pub(crate) fn credited(&self) -> u64 {
        self.credited
    }

    pub(crate) fn claimed(&self) -> u64 {
        self.claimed
    }

    /// The credits of `handle` as (height, atoms), oldest first.
    pub(crate) fn credits(&self, handle: &RegistryHandle) -> Vec<(u64, u64)> {
        self.credits.get(handle).map(|m| m.iter().map(|(h, a)| (*h, *a)).collect()).unwrap_or_default()
    }

    /// What a claim of `handle` in a block of `height` pays.
    pub(crate) fn mature(&self, handle: &RegistryHandle, height: u64, params: &RewardAccountParams) -> u64 {
        let Some(last) = height.checked_sub(params.maturity_blocks) else { return 0 };
        // The sum is bounded by `credited`, a u64.
        self.credits.get(handle).map(|m| m.range(..=last).map(|(_, a)| *a).sum()).unwrap_or(0)
    }

    /// Check a block's credits and claims against this (the parent's) state.
    pub(crate) fn stage(
        &self,
        params: &RewardAccountParams,
        height: u64,
        credits: &[(RegistryHandle, u64)],
        claims: &[(RegistryHandle, u64)],
    ) -> Result<AccountStage, AccountReject> {
        if credits.len() > MAX_BLOCK_CREDITS {
            return Err(AccountReject::TooManyCredits);
        }
        if claims.len() > MAX_BLOCK_CLAIMS {
            return Err(AccountReject::TooManyClaims);
        }
        let mut seen = HashSet::with_capacity(credits.len());
        let mut total = self.credited;
        for (handle, atoms) in credits {
            if *atoms == 0 {
                return Err(AccountReject::ZeroCredit);
            }
            if !seen.insert(*handle) {
                return Err(AccountReject::RepeatedCredit(*handle));
            }
            total = total.checked_add(*atoms).ok_or(AccountReject::Overflow)?;
        }
        let mut seen = HashSet::with_capacity(claims.len());
        for (handle, atoms) in claims {
            if !seen.insert(*handle) {
                return Err(AccountReject::RepeatedClaim(*handle));
            }
            // A block's own credits are never mature in it (`maturity_blocks` > 0 is a rule
            // of `Ledger::set_reward_accounts`), so the parent state decides.
            let mature = self.mature(handle, height, params);
            if mature == 0 || mature != *atoms {
                return Err(AccountReject::ClaimAmount { handle: *handle, mature, claimed: *atoms });
            }
        }
        Ok(AccountStage { credits: credits.to_vec(), claims: claims.to_vec() })
    }

    /// Apply a staged block.
    pub(crate) fn apply(&mut self, params: &RewardAccountParams, height: u64, stage: AccountStage) -> AccountUndo {
        let mut undo = AccountUndo { acc: self.acc, credits: Vec::new(), claims: Vec::new() };
        if stage.is_empty() {
            return undo;
        }
        let mut fields: Vec<Vec<u8>> = vec![self.acc.0.to_vec(), height.to_be_bytes().to_vec()];
        // Claims first: they take what was mature in the parent state.
        if let Some(last) = height.checked_sub(params.maturity_blocks) {
            for (handle, atoms) in &stage.claims {
                let Some(account) = self.credits.get_mut(handle) else { continue };
                let rest = account.split_off(&(last + 1));
                let taken: Vec<(u64, u64)> = std::mem::replace(account, rest).into_iter().collect();
                if account.is_empty() {
                    self.credits.remove(handle);
                }
                self.claimed += atoms;
                undo.claims.push((*handle, taken));
                fields.push([&[1u8][..], handle, &atoms.to_be_bytes()].concat());
            }
        }
        for (handle, atoms) in &stage.credits {
            *self.credits.entry(*handle).or_default().entry(height).or_insert(0) += atoms;
            self.credited += atoms;
            fields.push([&[0u8][..], handle, &atoms.to_be_bytes()].concat());
        }
        undo.credits = stage.credits;
        let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        self.acc = Digest64Bytes(crate::hash(b"z0.ledger.reward-accounts-acc.v1", &refs));
        undo
    }

    /// Take back the block of `height` that left `undo`.
    pub(crate) fn revert(&mut self, height: u64, undo: AccountUndo) {
        for (handle, atoms) in &undo.credits {
            if let Some(account) = self.credits.get_mut(handle) {
                account.remove(&height);
                if account.is_empty() {
                    self.credits.remove(handle);
                }
            }
            self.credited -= atoms;
        }
        for (handle, taken) in undo.claims {
            self.claimed -= taken.iter().map(|(_, a)| *a).sum::<u64>();
            self.credits.entry(handle).or_default().extend(taken);
        }
        self.acc = undo.acc;
    }

    /// For the state digest: totals and the running digest.
    pub(crate) fn digest(&self) -> Digest64 {
        crate::hash(
            b"z0.ledger.reward-accounts-state.v1",
            &[&self.credited.to_be_bytes(), &self.claimed.to_be_bytes(), &(self.credits.len() as u64).to_be_bytes(), &self.acc.0],
        )
    }

    #[cfg(test)]
    fn sum(&self) -> u64 {
        self.credits.values().flat_map(|m| m.values()).sum()
    }
}

crate::snap_struct!(AccountState { credits, credited, claimed, acc });
crate::snap_struct!(AccountUndo { acc, credits, claims });

impl crate::snap::Snap for Digest64Bytes {
    fn put(&self, out: &mut Vec<u8>) {
        crate::snap::Snap::put(&self.0, out);
    }
    fn take(r: &mut crate::snap::Reader<'_>) -> Option<Self> {
        Some(Self(crate::snap::Snap::take(r)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: RewardAccountParams = RewardAccountParams { maturity_blocks: 10 };
    const A: RegistryHandle = [1; 32];
    const B: RegistryHandle = [2; 32];

    fn block(s: &mut AccountState, height: u64, credits: &[(RegistryHandle, u64)], claims: &[(RegistryHandle, u64)]) -> AccountUndo {
        let stage = s.stage(&P, height, credits, claims).unwrap();
        let undo = s.apply(&P, height, stage);
        assert_eq!(s.sum(), s.outstanding());
        assert_eq!(s.credited(), s.claimed() + s.outstanding());
        undo
    }

    #[test]
    fn credits_mature_and_a_claim_takes_all_of_them() {
        let mut s = AccountState::default();
        block(&mut s, 1, &[(A, 5), (B, 7)], &[]);
        block(&mut s, 2, &[(A, 6)], &[]);
        block(&mut s, 5, &[(A, 100)], &[]);
        assert_eq!(s.credits(&A), vec![(1, 5), (2, 6), (5, 100)]);
        // One block early nothing of height 1 is mature.
        assert_eq!((s.mature(&A, 10, &P), s.mature(&A, 11, &P), s.mature(&A, 12, &P), s.mature(&A, 14, &P)), (0, 5, 11, 11));
        assert_eq!(s.stage(&P, 10, &[], &[(A, 5)]).err(), Some(AccountReject::ClaimAmount { handle: A, mature: 0, claimed: 5 }));
        // A claim is all of the mature credits or nothing.
        assert_eq!(s.stage(&P, 12, &[], &[(A, 5)]).err(), Some(AccountReject::ClaimAmount { handle: A, mature: 11, claimed: 5 }));
        assert!(s.stage(&P, 12, &[], &[(A, 12)]).is_err());
        assert!(s.stage(&P, 12, &[], &[(A, 11), (A, 11)]).is_err());
        assert_eq!(s.stage(&P, 12, &[], &[([9; 32], 1)]).err(), Some(AccountReject::ClaimAmount { handle: [9; 32], mature: 0, claimed: 1 }));

        let before = s.digest();
        let undo = block(&mut s, 12, &[(A, 1)], &[(A, 11), (B, 7)]);
        assert_eq!(s.credits(&A), vec![(5, 100), (12, 1)]);
        assert_eq!(s.credits(&B), vec![]);
        assert_eq!((s.credited(), s.claimed(), s.outstanding()), (119, 18, 101));
        // The same credits cannot be claimed twice.
        assert!(s.stage(&P, 13, &[], &[(B, 7)]).is_err());
        assert_ne!(s.digest(), before);

        s.revert(12, undo);
        assert_eq!(s.digest(), before);
        assert_eq!(s.credits(&A), vec![(1, 5), (2, 6), (5, 100)]);
        assert_eq!(s.credits(&B), vec![(1, 7)]);
        assert_eq!((s.credited(), s.claimed()), (118, 0));
    }

    #[test]
    fn a_block_s_credits_are_bounded_and_distinct() {
        let s = AccountState::default();
        assert_eq!(s.stage(&P, 1, &[(A, 0)], &[]).err(), Some(AccountReject::ZeroCredit));
        assert_eq!(s.stage(&P, 1, &[(A, 1), (A, 1)], &[]).err(), Some(AccountReject::RepeatedCredit(A)));
        let handle = |i: usize| {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(i as u64).to_be_bytes());
            h
        };
        let many: Vec<_> = (0..=MAX_BLOCK_CREDITS).map(|i| (handle(i), 1)).collect();
        assert_eq!(s.stage(&P, 1, &many, &[]).err(), Some(AccountReject::TooManyCredits));
        assert!(s.stage(&P, 1, &many[1..], &[]).is_ok());
        let claims: Vec<_> = (0..=MAX_BLOCK_CLAIMS).map(|i| (handle(i), 1)).collect();
        assert_eq!(s.stage(&P, 1, &[], &claims).err(), Some(AccountReject::TooManyClaims));
        let mut full = AccountState::default();
        block(&mut full, 1, &[(A, u64::MAX)], &[]);
        assert_eq!(full.stage(&P, 2, &[(B, 1)], &[]).err(), Some(AccountReject::Overflow));
    }

    #[test]
    fn an_empty_block_leaves_the_digest() {
        let mut s = AccountState::default();
        block(&mut s, 1, &[(A, 5)], &[]);
        let d = s.digest();
        let undo = block(&mut s, 2, &[], &[]);
        assert_eq!(s.digest(), d);
        s.revert(2, undo);
        assert_eq!(s.digest(), d);
    }
}

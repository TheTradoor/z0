//! Registry updates on the mining side (docs/governance.md).
//!
//! The ledger checks signatures, sequence, delay and cancels (`z0_ledger::governance`). This
//! module gives the payloads of kinds 1 to 4 their meaning and builds the registry in force at a
//! height: the genesis treasury and anchor registry, then every update applied by that height
//! (uncancelled, activation reached), in sequence order.
//!
//! Payloads:
//! * set treasury: `target (1) | id (1) | len (2, big-endian) | bytes`. Target 0 is the
//!   network-wide SHA256d script, 1 the Quantus rewards preimage (32 bytes), 2 the treasury
//!   script of anchor chain `id`. Only the script changes, never a share;
//! * add chain: an anchor chain spec in the node's format ([`ChainSpecCodec`]); its activation
//!   is the later of the spec's and the update's. Every format must be implemented;
//! * disable or enable entry: `id (1)`. Disable sets the entry's deactivation to the update's
//!   activation height, enable clears it.
//!
//! Nothing here can reach emission, fees, proof suites, families, targets or the delay.

use std::borrow::Cow;
use std::sync::Arc;

use z0_ledger::governance::{ActionKind, GovernancePolicy, GovernanceState, UpdateRecord};

use crate::registry::{AnchorChain, AnchorParams};
use crate::treasury::TreasuryParams;

pub use z0_ledger::governance::payload::{decode_set_treasury, encode_entry, encode_set_treasury, TreasuryTarget, MAX_TREASURY_SCRIPT_BYTES};

/// Decodes an add-chain payload into a registry entry (the node's spec format).
pub trait ChainSpecCodec: Send + Sync {
    fn decode(&self, payload: &[u8]) -> Result<AnchorChain, String>;
}

/// The genesis registry and how to read add-chain payloads.
#[derive(Clone)]
pub struct RegistryRules {
    pub treasury: TreasuryParams,
    pub anchoring: Option<AnchorParams>,
    pub aux_chain_id: u32,
    pub codec: Option<Arc<dyn ChainSpecCodec>>,
}

/// The registry in force at one height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry<'a> {
    pub treasury: Cow<'a, TreasuryParams>,
    pub anchoring: Option<Cow<'a, AnchorParams>>,
}

impl RegistryRules {
    /// Genesis plus the updates applied at `h`.
    pub fn at<'a>(&'a self, state: &GovernanceState, h: u64) -> Registry<'a> {
        let mut r = Registry { treasury: Cow::Borrowed(&self.treasury), anchoring: self.anchoring.as_ref().map(Cow::Borrowed) };
        for u in state.applied_at(h) {
            // Every applied update was checked against the registry before it; one that no
            // longer fits (a target removed by nothing, since nothing removes) is skipped.
            let _ = self.apply(&mut r, u);
        }
        r
    }

    fn apply(&self, r: &mut Registry<'_>, u: &UpdateRecord) -> Result<(), String> {
        match u.kind {
            ActionKind::SetTreasury => {
                let (target, bytes) = decode_set_treasury(&u.payload).ok_or("set treasury: bad payload")?;
                match target {
                    TreasuryTarget::Sha256d => r.treasury.to_mut().sha256d_script = bytes,
                    TreasuryTarget::Quantus => r.treasury.to_mut().quantus_rewards_preimage = bytes.try_into().map_err(|_| "set treasury: preimage is 32 bytes")?,
                    TreasuryTarget::Anchor(id) => {
                        let a = r.anchoring.as_mut().ok_or("set treasury: no anchor registry")?.to_mut();
                        a.chains.iter_mut().find(|c| c.id == id).ok_or("set treasury: unknown chain")?.treasury.script = bytes;
                    }
                }
            }
            ActionKind::AddChain => {
                let codec = self.codec.as_ref().ok_or("add chain: this network reads no chain specs")?;
                let mut chain = codec.decode(&u.payload)?;
                if let Some(why) = chain.unimplemented() {
                    return Err(format!("add chain: {why}"));
                }
                chain.activation = chain.activation.max(u.activation_height);
                let a = r.anchoring.as_mut().ok_or("add chain: no anchor registry")?.to_mut();
                if a.chain(chain.id).is_some() {
                    return Err("add chain: the id is taken".into());
                }
                a.chains.push(chain);
            }
            ActionKind::DisableEntry | ActionKind::EnableEntry => {
                let [id] = u.payload[..] else { return Err("entry: bad payload".into()) };
                let a = r.anchoring.as_mut().ok_or("entry: no anchor registry")?.to_mut();
                let c = a.chains.iter_mut().find(|c| c.id == id).ok_or("entry: unknown chain")?;
                if u.kind == ActionKind::DisableEntry {
                    c.deactivation = Some(c.deactivation.map_or(u.activation_height, |d| d.min(u.activation_height)).max(c.activation + 1));
                } else {
                    c.deactivation = None;
                }
            }
            ActionKind::RotateKeys | ActionKind::Cancel => {}
        }
        Ok(())
    }
}

impl GovernancePolicy for RegistryRules {
    /// The update must apply to the registry of the earlier uncancelled updates (all of them,
    /// pending ones included, in sequence order) and leave a valid registry.
    fn check_action(&self, kind: ActionKind, payload: &[u8], activation_height: u64, earlier: &[UpdateRecord]) -> Result<(), String> {
        let mut r = Registry { treasury: Cow::Borrowed(&self.treasury), anchoring: self.anchoring.as_ref().map(Cow::Borrowed) };
        for u in earlier.iter().filter(|u| u.kind != ActionKind::Cancel && u.cancelled_at.is_none()) {
            let _ = self.apply(&mut r, u);
        }
        let this = UpdateRecord {
            sequence: 0,
            inclusion_height: 0,
            activation_height,
            kind,
            payload: payload.to_vec(),
            id: [0; 64],
            cancelled_at: None,
        };
        self.apply(&mut r, &this)?;
        r.treasury.validate().map_err(str::to_string)?;
        if let Some(a) = &r.anchoring {
            a.validate(self.aux_chain_id).map_err(str::to_string)?;
        }
        Ok(())
    }
}

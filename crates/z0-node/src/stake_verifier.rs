//! Which stake suite 1 verifier z0d uses (suites >= 2 are in `stake_suites.rs`).
//!
//! * `dev_stake_native: true` on a `z0-dev*` network: the dev-native verifier (feature
//!   `dev-stake-native`), which reveals the witness. Refused on main and test.
//! * Otherwise suite 1 stake transactions are refused.
//!
//! network.json `staking_proofs` (the old OpenVM bond and stake guests) is refused. A node
//! configured for a verifier its build lacks refuses to start rather than reject blocks its
//! peers accept.

use std::path::Path;

use serde::{Deserialize, Serialize};
use z0_ledger::StakeProofVerifier;

use crate::node::NodeError;
use crate::params::{NetworkParams, PaymentPins};

/// Pins of the two OpenVM stake programs. Parsed only so that a network.json that still has
/// them is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakingProofPins {
    /// Bond guest (bond creation and exit): `pipeline/pinned_bond_*`.
    pub bond: PaymentPins,
    /// Stake guest (attestation + claim): `pipeline/pinned_stake_*`.
    pub stake: PaymentPins,
}

/// Name of the stake verifier `params` selects, as reported by `getstakinginfo.verifier`.
pub fn verifier_name(params: &NetworkParams) -> &'static str {
    if params.dev_stake_native {
        "dev-native"
    } else {
        "none"
    }
}

/// The stake verifier for this network (see the module docs).
pub fn configured_stake_verifier(params: &NetworkParams, _: &Path) -> Result<Option<Box<dyn StakeProofVerifier>>, NodeError> {
    if params.staking_proofs.is_some() {
        return Err(NodeError::Params(
            "network.json configures `staking_proofs` (the OpenVM verifier), which z0d no longer supports; use stake_suites; refusing to start".into(),
        ));
    }
    dev_native(params)
}

/// The dev-native verifier (reveals witnesses): only on a dev network that opts in, in a z0d
/// built with `dev-stake-native`. It uses the network's stake parameters
/// (`StakeParams::from_emission`).
#[cfg(feature = "dev-stake-native")]
fn dev_native(params: &NetworkParams) -> Result<Option<Box<dyn StakeProofVerifier>>, NodeError> {
    if !params.dev_stake_native {
        return Ok(None);
    }
    if !params.is_dev() {
        return Err(NodeError::Params("dev_stake_native reveals stakers' private witnesses and is refused outside dev networks".into()));
    }
    let relation = z0_stake::StakeParams::from_emission(params.emission()).with_note_version(params.note_version());
    if relation == z0_stake::StakeParams::DEV {
        return Ok(Some(Box::new(z0_ledger::NativeStakeVerifier)));
    }
    Ok(Some(Box::new(z0_ledger::NativeStakeVerifierFor(relation))))
}

#[cfg(not(feature = "dev-stake-native"))]
fn dev_native(params: &NetworkParams) -> Result<Option<Box<dyn StakeProofVerifier>>, NodeError> {
    if params.dev_stake_native {
        // Refusing to start beats silently rejecting blocks with stake transactions peers accept.
        return Err(NodeError::Params(
            "network.json sets dev_stake_native but this z0d was built without the `dev-stake-native` feature; refusing to start".into(),
        ));
    }
    Ok(None)
}

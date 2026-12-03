//! Which stake proof verifier z0d uses.
//!
//! * network.json `staking_proofs` (`{"bond": {vk_path, vk_sha3_512, exe_commit}, "stake": {...}}`):
//!   the legacy OpenVM bond and stake guests. This z0d has no OpenVM verifier and refuses to
//!   start with them. Stake suites (`stake_suites`) are verified in `stake_suites`.
//! * `dev_stake_native: true` on a `z0-dev*` network: the dev-native verifier (feature
//!   `dev-stake-native`), which reveals the witness. Refused on main and test.
//! * Neither: stake transactions are refused.
//!
//! Setting both is refused. A node configured for a verifier its build lacks refuses to start
//! rather than reject blocks its peers accept.

use std::path::Path;

use serde::{Deserialize, Serialize};
use z0_ledger::StakeProofVerifier;

use crate::node::NodeError;
use crate::params::{NetworkParams, PaymentPins};

/// Pins of the two OpenVM stake programs, from the operator's own reviewed build.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakingProofPins {
    /// Bond guest (bond creation and exit): `pipeline/pinned_bond_*`.
    pub bond: PaymentPins,
    /// Stake guest (attestation + claim): `pipeline/pinned_stake_*`.
    pub stake: PaymentPins,
}

/// Name of the stake verifier `params` selects, as reported by `getstakinginfo.verifier`.
pub fn verifier_name(params: &NetworkParams) -> &'static str {
    if params.staking_proofs.is_some() {
        "openvm"
    } else if params.dev_stake_native {
        "dev-native"
    } else {
        "none"
    }
}

/// The stake verifier for this network (see the module docs). `dir` resolves relative
/// `vk_path`s (the data directory).
pub fn configured_stake_verifier(params: &NetworkParams, dir: &Path) -> Result<Option<Box<dyn StakeProofVerifier>>, NodeError> {
    if params.staking_proofs.is_some() && params.dev_stake_native {
        return Err(NodeError::Params(
            "network.json sets both staking_proofs and dev_stake_native; choose one stake proof format".into(),
        ));
    }
    if let Some(pins) = &params.staking_proofs {
        return openvm(pins, dir).map(Some);
    }
    dev_native(params)
}

fn openvm(_: &StakingProofPins, _: &Path) -> Result<Box<dyn StakeProofVerifier>, NodeError> {
    Err(NodeError::Params(
        "network.json configures `staking_proofs` but this z0d has no OpenVM verifier; refusing to start".into(),
    ))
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

//! Reward accounts (docs/issuance.md): miner credits paid to this wallet's registered address,
//! kept by the ledger until a claim turns every mature credit into one ordinary note.
//!
//! A claim needs no key: the note can only go to the account's own address. The wallet asks its
//! node (`claimrewards`), and that node puts the claim into the blocks built from its templates.
//! Claim requests are not relayed to other nodes, so a node that does not mine, or whose
//! templates no miner uses, never gets the claim into a block; ask a node that mines or the pool
//! that paid the credits.

use serde_json::{json, Value};

use crate::node::NodeRpc;
use crate::{Wallet, WalletError};

/// The reward account of this wallet's address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RewardAccount {
    /// Blocks a credit waits before it can be claimed.
    pub maturity_blocks: u64,
    /// Atoms of all credits.
    pub total: u64,
    /// Atoms of the credits that are mature now.
    pub claimable: u64,
    /// Each credit as (height, atoms), oldest first.
    pub credits: Vec<(u64, u64)>,
}

/// What a network offers this wallet for reward accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewardAccountState {
    /// The network has no reward accounts, or this wallet's address has no short form.
    Unsupported,
    /// The address is not registered, so no credit can be paid to it.
    Unregistered,
    Account(RewardAccount),
}

/// Whether the node's chain, which must be the wallet's, has reward accounts for this wallet.
fn check_chain(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<bool, WalletError> {
    let v = rpc.call("getinfo", json!({}))?;
    let chain = v.get("chain_id").and_then(Value::as_str).and_then(|s| hex::decode(s).ok());
    if chain.as_deref() != Some(&wallet.chain_id()[..]) {
        let node = v.get("network").and_then(Value::as_str).unwrap_or("unknown").to_string();
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node });
    }
    Ok(wallet.is_tagged() && v.get("reward_accounts").is_some_and(|r| r.is_object()))
}

/// This wallet's reward account on its node.
pub fn reward_account(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<RewardAccountState, WalletError> {
    if !check_chain(wallet, rpc)? {
        return Ok(RewardAccountState::Unsupported);
    }
    if !crate::send::is_registered(wallet, rpc)? {
        return Ok(RewardAccountState::Unregistered);
    }
    let v = rpc.call("getrewardaccount", json!({ "address": wallet.capability_hex() }))?;
    let num = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).ok_or_else(|| WalletError::Format(format!("node: getrewardaccount {k}")));
    let credits = v
        .get("credits")
        .and_then(Value::as_array)
        .ok_or_else(|| WalletError::Format("node: getrewardaccount credits".into()))?
        .iter()
        .map(|c| Ok((num(c, "height")?, num(c, "atoms")?)))
        .collect::<Result<Vec<_>, WalletError>>()?;
    let account = RewardAccount { maturity_blocks: num(&v, "maturity_blocks")?, total: num(&v, "total")?, claimable: num(&v, "claimable")?, credits };
    let sum = account.credits.iter().try_fold(0u64, |s, (_, a)| s.checked_add(*a));
    if sum != Some(account.total) || account.claimable > account.total {
        return Err(WalletError::Node("the node's reward account does not add up".into()));
    }
    Ok(RewardAccountState::Account(account))
}

/// Ask the node to claim this wallet's reward account: one note of every mature credit, in the
/// next block built from its template, and again as later credits mature until the account is
/// empty. Returns the atoms claimable now (0: nothing is mature yet).
pub fn claim_rewards(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<u64, WalletError> {
    if !check_chain(wallet, rpc)? {
        return Err(WalletError::Format("this network has no reward accounts".into()));
    }
    let v = rpc.call("claimrewards", json!({ "address": wallet.capability_hex() }))?;
    v.get("claimable").and_then(Value::as_u64).ok_or_else(|| WalletError::Format("node: claimrewards claimable".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node with reward accounts or not, the wallet's address registered or not, and one
    /// `getrewardaccount` answer. Records the addresses it was asked about.
    struct Accounts {
        chain: [u8; 32],
        enabled: bool,
        registered: bool,
        account: Value,
        asked: Vec<(String, String)>,
    }

    impl NodeRpc for Accounts {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            let address = params.get("address").and_then(Value::as_str).unwrap_or("").to_string();
            self.asked.push((method.to_string(), address));
            match method {
                "getinfo" => Ok(json!({"network": "z0-dev", "chain_id": hex::encode(self.chain), "reward_accounts": if self.enabled { json!({"maturity_blocks": 3}) } else { Value::Null }})),
                "resolveaddress" => Ok(json!({"found": self.registered})),
                "getrewardaccount" => Ok(self.account.clone()),
                "claimrewards" => Ok(json!({"requested": true, "claimable": 2})),
                m => panic!("{m}"),
            }
        }
    }

    fn wallet(form: crate::CapabilityForm) -> Wallet {
        Wallet::create_with_phrase_as("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests(), form).unwrap().0
    }

    #[test]
    fn account_states_and_claim() {
        let w = wallet(crate::CapabilityForm::V3(None));
        let account = json!({"maturity_blocks": 3, "total": 5, "claimable": 2, "credits": [{"height": 2, "atoms": 2}, {"height": 4, "atoms": 3}]});
        let mut node = Accounts { chain: w.chain_id(), enabled: true, registered: true, account, asked: Vec::new() };
        let expected = RewardAccount { maturity_blocks: 3, total: 5, claimable: 2, credits: vec![(2, 2), (4, 3)] };
        assert_eq!(reward_account(&w, &mut node).unwrap(), RewardAccountState::Account(expected));
        assert_eq!(claim_rewards(&w, &mut node).unwrap(), 2);
        // The node is asked about this wallet's own capability only.
        for (m, a) in &node.asked {
            if m == "getrewardaccount" || m == "claimrewards" {
                assert_eq!(a, w.capability_hex());
            }
        }

        // Credits that do not add up to the total, or more claimable than the total.
        node.account = json!({"maturity_blocks": 3, "total": 6, "claimable": 2, "credits": [{"height": 2, "atoms": 2}, {"height": 4, "atoms": 3}]});
        assert!(reward_account(&w, &mut node).is_err());
        node.account = json!({"maturity_blocks": 3, "total": 1, "claimable": 2, "credits": [{"height": 2, "atoms": 1}]});
        assert!(reward_account(&w, &mut node).is_err());

        node.registered = false;
        assert_eq!(reward_account(&w, &mut node).unwrap(), RewardAccountState::Unregistered);
        node.enabled = false;
        assert_eq!(reward_account(&w, &mut node).unwrap(), RewardAccountState::Unsupported);
        assert!(claim_rewards(&w, &mut node).is_err());
        // Another chain.
        node.chain = [9; 32];
        assert!(matches!(reward_account(&w, &mut node), Err(WalletError::WrongChain { .. })));
    }

    #[test]
    fn a_version_2_address_has_no_account() {
        let w = wallet(crate::CapabilityForm::V2);
        let mut node = Accounts { chain: w.chain_id(), enabled: true, registered: true, account: Value::Null, asked: Vec::new() };
        assert_eq!(reward_account(&w, &mut node).unwrap(), RewardAccountState::Unsupported);
    }
}

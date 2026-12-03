//! Transfer history per address, for exchanges and the wallet RPC.
//!
//! Incoming: every note the wallet holds (payments found by trial decryption, reward notes),
//! attributed to the address it paid (`ScanState::address_of`), except the change outputs of
//! the wallet's own payments. Outgoing: the payments the wallet sent (`ScanState::sent`); the
//! height is that of the block that spent the input note.
//!
//! Confirmations count the block itself (`tip - height + 1`). `final` is `height <=` the node's
//! finalized height at the last sync. Credit deposits when final.

use serde_json::{json, Value};

use crate::scan::NoteRole;
use crate::Wallet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub direction: Direction,
    pub amount: u64,
    pub fee: u64,
    /// Subaddress index (0 = primary) for incoming; 0 for outgoing.
    pub address_index: u32,
    /// The receiving address (incoming) or the recipient address (outgoing), when known.
    pub address: Option<String>,
    pub label: String,
    pub height: Option<u64>,
    pub confirmations: u64,
    pub is_final: bool,
    /// Incoming: note commitment. Outgoing: the recipient output's commitment.
    pub commitment: String,
    /// Outgoing: payment id.
    pub id: Option<String>,
    /// Incoming: `payment`, `miner`, `development` or `staking`.
    pub kind: &'static str,
    pub spent: bool,
}

impl Transfer {
    pub fn to_json(&self) -> Value {
        json!({
            "type": match self.direction { Direction::In => "in", Direction::Out => "out" },
            "amount": self.amount,
            "fee": self.fee,
            "subaddress": self.address_index,
            "address": self.address,
            "label": self.label,
            "height": self.height,
            "confirmations": self.confirmations,
            "final": self.is_final,
            "commitment": self.commitment,
            "id": self.id,
            "kind": self.kind,
            "spent": self.spent,
        })
    }
}

fn role(r: NoteRole) -> &'static str {
    match r {
        NoteRole::Miner => "miner",
        NoteRole::Development => "development",
        NoteRole::Staking => "staking",
        NoteRole::Payment => "payment",
        NoteRole::Founder => "founder",
        NoteRole::LaunchReserve => "launch-reserve",
    }
}

/// Transfers at or above `min_height` (outgoing ones not mined yet are included when
/// `min_height` is 0), oldest first.
pub fn list(wallet: &Wallet, incoming: bool, outgoing: bool, min_height: u64) -> Vec<Transfer> {
    let s = wallet.scan();
    let tip = s.cursor().map_or(0, |c| c.height);
    let conf = |h: u64| if h <= tip { tip - h + 1 } else { 0 };
    let change: std::collections::BTreeSet<&str> = s.sent.iter().flat_map(|p| p.change_outputs.iter().map(String::as_str)).collect();
    let mut out = Vec::new();
    if incoming {
        for n in s.notes.iter().filter(|n| n.height >= min_height && !change.contains(n.commitment.as_str())) {
            let index = s.address_index(&n.commitment);
            let label = wallet.addresses().iter().find(|a| a.index == index).map(|a| a.label.clone()).unwrap_or_default();
            out.push(Transfer {
                direction: Direction::In,
                amount: n.amount,
                fee: 0,
                address_index: index,
                address: wallet.address_of(index),
                label,
                height: Some(n.height),
                confirmations: conf(n.height),
                is_final: n.height <= s.finalized,
                commitment: n.commitment.clone(),
                id: None,
                kind: role(n.role),
                spent: n.spent_height.is_some(),
            });
        }
    }
    if outgoing {
        for p in &s.sent {
            let height = p.inputs.iter().filter_map(|c| s.notes.iter().find(|n| &n.commitment == c)).filter_map(|n| n.spent_height).max();
            if height.map_or(min_height > 0, |h| h < min_height) {
                continue;
            }
            let address = hex::decode(&p.recipient).ok().and_then(|c| crate::address::display_address(&c));
            out.push(Transfer {
                direction: Direction::Out,
                amount: p.amount,
                fee: p.fee,
                address_index: 0,
                address,
                label: p.to.clone(),
                height,
                confirmations: height.map_or(0, conf),
                is_final: height.is_some_and(|h| h <= s.finalized),
                commitment: p.commitment.clone(),
                id: Some(p.id.clone()),
                kind: "payment",
                spent: false,
            });
        }
    }
    out.sort_by_key(|t| (t.height.unwrap_or(u64::MAX), t.direction == Direction::Out));
    out
}

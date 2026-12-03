//! Payment proofs (`z0pay1...`): show anyone that one output pays a given amount to a given z0
//! address, without revealing anything else.
//!
//! A proof is the note opening of one output plus the recipient's address:
//!
//! ```text
//! z0pay1 + Bech32m( version 1 || creator (0 sender, 1 recipient) || chain_id[32]
//!                   || height u64 || u16 len || opening || u16 len || capability )
//! ```
//!
//! The opening is the RecipientV2 note opening the sender built (and encrypted to the
//! recipient): chain, creation version, asset, amount, owner binding, nullifier-secret binding,
//! KEM key binding, serial, blinding, payment policy. The sender kept it when it paid
//! (`ScanState::sent`); the recipient has it from trial decryption. Either can make the proof.
//!
//! Verification (anyone, with a node): decode; the capability must be valid for the node's
//! chain; the opening's three bindings must equal the capability's (owner binding, nullifier
//! binding, `H(chain, KEM key)`), its asset must be native and its policy a payment; the
//! commitment `C = SHA3-512(domain, opening)` is recomputed; then `gettxstatus {commitment: C}`
//! must find C on the node's best chain at the stated height, which gives the confirmations and
//! whether the block is final. The result: C is in block B and pays amount A to address X.
//! z0 notes carry no memo, so a proof has none: exchanges tell customers apart by subaddress.
//!
//! What a proof reveals: this one note's amount, recipient address, serial and blinding, so the
//! verifier can recompute that note's commitment and find its block. It does not reveal the
//! note's nullifier (that needs the recipient's nullifier secret), so the verifier cannot tell
//! whether or when the note is spent. It reveals nothing about other outputs of the same
//! payment, the sender, the inputs, balances or any key. A tampered amount, address or
//! blinding changes C, which then is not on chain.

use serde_json::{json, Value};
use z0_relation::{RecipientCapability, MAX_CAPABILITY_BYTES, MAX_RECIPIENT_OPENING_BYTES};

use crate::node::{node_info, NodeRpc};
use crate::scan::Note;
use crate::subaddress::{opening_commitment, opening_pays};
use crate::{Wallet, WalletError};

pub const HRP: &str = "z0pay";
const VERSION: u8 = 1;
/// Longest proof string accepted.
pub const MAX_PROOF_CHARS: usize = 8192;

fn bad(m: impl Into<String>) -> WalletError {
    WalletError::Format(m.into())
}

/// Who made a proof (information only; both forms are verified the same way).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Creator {
    Sender,
    Recipient,
}

/// A decoded proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentProof {
    pub creator: Creator,
    pub chain_id: [u8; 32],
    pub height: u64,
    pub opening: Vec<u8>,
    pub capability: Vec<u8>,
}

/// What a verified proof establishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub commitment: String,
    pub amount: u64,
    pub address: String,
    pub height: u64,
    pub block_id: String,
    pub confirmations: u64,
    pub is_final: bool,
    pub kind: String,
    pub creator: Creator,
    /// Always `None`: z0 notes have no memo field.
    pub memo: Option<String>,
}

impl Verified {
    pub fn to_json(&self) -> Value {
        json!({
            "valid": true,
            "commitment": self.commitment,
            "amount": self.amount,
            "address": self.address,
            "height": self.height,
            "block_id": self.block_id,
            "confirmations": self.confirmations,
            "final": self.is_final,
            "kind": self.kind,
            "creator": match self.creator { Creator::Sender => "sender", Creator::Recipient => "recipient" },
            "memo": self.memo,
        })
    }
}

impl PaymentProof {
    pub fn encode(&self) -> String {
        let mut b = Vec::with_capacity(48 + self.opening.len() + self.capability.len());
        b.push(VERSION);
        b.push(match self.creator {
            Creator::Sender => 0,
            Creator::Recipient => 1,
        });
        b.extend_from_slice(&self.chain_id);
        b.extend_from_slice(&self.height.to_be_bytes());
        for f in [&self.opening, &self.capability] {
            b.extend_from_slice(&(f.len() as u16).to_be_bytes());
            b.extend_from_slice(f);
        }
        z0_address::raw::encode(HRP, &b)
    }

    pub fn decode(text: &str) -> Result<Self, WalletError> {
        let b = z0_address::raw::decode(text, HRP, MAX_PROOF_CHARS).map_err(|e| bad(format!("payment proof: {e}")))?;
        let take = |at: &mut usize, n: usize| -> Result<&[u8], WalletError> {
            let s = b.get(*at..*at + n).ok_or_else(|| bad("payment proof: truncated"))?;
            *at += n;
            Ok(s)
        };
        let mut at = 0;
        if take(&mut at, 1)? != [VERSION] {
            return Err(bad("payment proof: unsupported version"));
        }
        let creator = match take(&mut at, 1)?[0] {
            0 => Creator::Sender,
            1 => Creator::Recipient,
            _ => return Err(bad("payment proof: bad creator")),
        };
        let chain_id: [u8; 32] = take(&mut at, 32)?.try_into().expect("32 bytes");
        let height = u64::from_be_bytes(take(&mut at, 8)?.try_into().expect("8 bytes"));
        let mut field = |max: usize| -> Result<Vec<u8>, WalletError> {
            let n = u16::from_be_bytes(take(&mut at, 2)?.try_into().expect("2 bytes")) as usize;
            if n > max {
                return Err(bad("payment proof: field too long"));
            }
            Ok(take(&mut at, n)?.to_vec())
        };
        let opening = field(MAX_RECIPIENT_OPENING_BYTES)?;
        let capability = field(MAX_CAPABILITY_BYTES)?;
        if at != b.len() {
            return Err(bad("payment proof: trailing bytes"));
        }
        Ok(Self { creator, chain_id, height, opening, capability })
    }

    /// The checks that need no node: valid capability, opening pays it, native payment.
    /// Returns (commitment, amount).
    pub fn check_offline(&self) -> Result<([u8; 64], u64), WalletError> {
        let cap = RecipientCapability::from_bytes(&self.capability, self.chain_id).map_err(|e| bad(format!("payment proof: address: {e:?}")))?;
        let c = opening_commitment(&self.opening);
        let f = opening_pays(&self.opening, &cap, &c).ok_or_else(|| bad("payment proof: the opening does not pay this address"))?;
        if f.asset_id != [0u8; 32] {
            return Err(bad("payment proof: not a native Z0 note"));
        }
        Ok((c, f.amount))
    }
}

/// Look `commitment` up on the node's best chain: (height, block id, confirmations, final, kind).
fn locate(rpc: &mut dyn NodeRpc, commitment: &[u8; 64]) -> Result<Option<(u64, String, u64, bool, String)>, WalletError> {
    let v = rpc.call("gettxstatus", json!({"commitment": hex::encode(commitment)}))?;
    if v.get("found").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    let u = |k: &str| v.get(k).and_then(Value::as_u64).ok_or_else(|| bad(format!("gettxstatus: {k}")));
    Ok(Some((
        u("height")?,
        v.get("block_id").and_then(Value::as_str).unwrap_or_default().to_string(),
        u("confirmations")?,
        v.get("final").and_then(Value::as_bool).unwrap_or(false),
        v.get("kind").and_then(Value::as_str).unwrap_or("output").to_string(),
    )))
}

/// Verify a proof against the chain (the node must serve the proof's chain). With
/// `expected_address`, the proof must also pay exactly that address.
pub fn verify(rpc: &mut dyn NodeRpc, text: &str, expected_address: Option<&str>) -> Result<Verified, WalletError> {
    let p = PaymentProof::decode(text)?;
    let info = node_info(rpc)?;
    if info.chain_id != p.chain_id {
        return Err(bad(format!("payment proof is for another network than the node's ({})", info.network)));
    }
    let (c, amount) = p.check_offline()?;
    let address = z0_address::encode(&p.capability, p.chain_id).map_err(|e| bad(format!("payment proof: address: {e}")))?;
    if let Some(x) = expected_address {
        let want = z0_address::decode(x, p.chain_id).map_err(|e| bad(format!("expected address: {e}")))?;
        if want != p.capability {
            return Err(bad("payment proof pays a different address"));
        }
    }
    let (height, block_id, confirmations, is_final, kind) =
        locate(rpc, &c)?.ok_or_else(|| bad("payment proof: the note commitment is not on the node's best chain"))?;
    if height != p.height {
        return Err(bad(format!("payment proof: the note is in block {height}, the proof claims {}", p.height)));
    }
    Ok(Verified { commitment: hex::encode(c), amount, address, height, block_id, confirmations, is_final, kind, creator: p.creator, memo: None })
}

fn hex_bytes(s: &str, what: &str) -> Result<Vec<u8>, WalletError> {
    hex::decode(s).map_err(|_| bad(format!("{what}: not hex")))
}

/// Opening bytes of one of our notes (payment notes: the decrypted opening; reward notes: the
/// public opening rebuilt from serial and blinding).
fn note_opening(wallet: &Wallet, note: &Note) -> Result<(Vec<u8>, Vec<u8>), WalletError> {
    let index = wallet.scan().address_index(&note.commitment);
    let cap = wallet.address_capability(index).ok_or_else(|| bad("note paid to an unknown subaddress"))?;
    let opening = match &note.opening {
        Some(h) => hex_bytes(h, "note opening")?,
        None => {
            let rc = RecipientCapability::from_bytes(&cap, wallet.chain_id()).map_err(|e| bad(format!("{e:?}")))?;
            let arr = |s: &str| -> Result<[u8; 32], WalletError> { hex_bytes(s, "note")?.try_into().map_err(|_| bad("note: 32 bytes")) };
            z0_relation::NoteOpening::new_recipient(
                z0_relation::NoteParameters {
                    chain_id: wallet.chain_id(),
                    creation_version: wallet.protocol_version(),
                    asset_id: z0_relation::NATIVE_ASSET_ID,
                    amount: z0_core::Amount::from_atomic(note.amount),
                    serial: arr(&note.serial)?,
                    policy: z0_relation::NotePolicy::Payment,
                },
                &rc,
                arr(&note.blinding)?,
            )
            .map_err(|e| bad(format!("{e:?}")))?
            .private_opening_bytes()
            .to_vec()
        }
    };
    Ok((opening, cap))
}

/// A proof for a note this wallet RECEIVED (or a reward note it holds), by commitment (hex).
pub fn prove_received(wallet: &Wallet, commitment: &str) -> Result<String, WalletError> {
    let c = commitment.trim().to_ascii_lowercase();
    let note = wallet.scan().notes.iter().find(|n| n.commitment == c).ok_or_else(|| bad("no note of this wallet has that commitment"))?;
    let (opening, capability) = note_opening(wallet, note)?;
    let p = PaymentProof { creator: Creator::Recipient, chain_id: wallet.chain_id(), height: note.height, opening, capability };
    if hex::encode(p.check_offline()?.0) != c {
        return Err(bad("stored note does not recompute to its commitment"));
    }
    Ok(p.encode())
}

/// A proof for a payment this wallet SENT, by payment id or recipient output commitment (hex).
/// The node is asked for the block that holds the output (it must be mined).
pub fn prove_sent(wallet: &Wallet, rpc: &mut dyn NodeRpc, id_or_commitment: &str) -> Result<String, WalletError> {
    let k = id_or_commitment.trim().to_ascii_lowercase();
    let s = wallet.scan().sent.iter().find(|s| s.id == k || s.commitment == k).ok_or_else(|| bad("no payment sent by this wallet has that id or commitment"))?;
    let mut p = PaymentProof {
        creator: Creator::Sender,
        chain_id: wallet.chain_id(),
        height: 0,
        opening: hex_bytes(&s.opening, "sent opening")?,
        capability: hex_bytes(&s.recipient, "sent recipient")?,
    };
    let (c, _) = p.check_offline()?;
    let (height, ..) = locate(rpc, &c)?.ok_or_else(|| bad("the payment is not mined on the node's best chain yet"))?;
    p.height = height;
    Ok(p.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_core::Amount;
    use z0_relation::{NoteOpening, NoteParameters, NotePolicy, WalletKeys, NATIVE_ASSET_ID};

    const CHAIN: [u8; 32] = *b"z0-dev\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    #[test]
    fn encode_decode_and_offline_refusals() {
        let k = WalletKeys::generate().unwrap();
        let cap = k.recipient_capability(CHAIN).unwrap();
        let o = NoteOpening::new_recipient(
            NoteParameters { chain_id: CHAIN, creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(5), serial: [1; 32], policy: NotePolicy::Payment },
            &cap,
            [2; 32],
        )
        .unwrap();
        let p = PaymentProof { creator: Creator::Sender, chain_id: CHAIN, height: 9, opening: o.private_opening_bytes().to_vec(), capability: cap.to_bytes() };
        let s = p.encode();
        assert!(s.starts_with("z0pay1"), "{}", &s[..10]);
        assert!(s.len() < MAX_PROOF_CHARS);
        let back = PaymentProof::decode(&s).unwrap();
        assert_eq!(back, p);
        assert_eq!(back.check_offline().unwrap(), (o.commitment(), 5));
        // Another address: the bindings do not match.
        let mut q = p.clone();
        q.capability = WalletKeys::generate().unwrap().recipient_capability(CHAIN).unwrap().to_bytes();
        assert!(q.check_offline().is_err());
        // A changed amount still parses but recomputes to another commitment (checked on chain);
        // a changed binding is refused offline.
        let mut r = p.clone();
        r.opening[200] ^= 1;
        assert!(r.check_offline().is_err() || r.check_offline().unwrap().0 != o.commitment());
        assert!(PaymentProof::decode(&s[..s.len() - 1]).is_err());
        assert!(PaymentProof::decode("z0dev1qqqq").is_err());
    }
}

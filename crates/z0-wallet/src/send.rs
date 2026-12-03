//! Send: build a private payment from this wallet's notes and its own node.
//!
//! Flow (`z0-wallet send`, the GUI's Send screen):
//!
//! 1. [`prepare_send`] (keys unlocked, a few seconds): pick an input note, build the recipient
//!    output and the change output, ask the node for the spend witness (`getspendwitness`: the
//!    anchor, the note's membership path under it, the origin record and its path in the origin
//!    snapshot at the reference height r = tip, and the exact `TransportContext`), sign, encrypt the
//!    outputs, and run the pinned relation natively (`evaluate_transport_payment`) so a bad witness is
//!    caught in milliseconds instead of after a 20-minute proof. Produces the prover input file
//!    (secret) and the canonical statement.
//! 2. [`crate::prover::prove`]: the external prover.
//! 3. [`submit`] (`submitpayment` with `reference_height = r`) and [`record_pending`]: the input
//!    is locked until the payment is mined (then spent) or its window passes (then released).
//!
//! Shape (privacy padding, docs/privacy.md): one input note (the smallest spendable note that
//! covers amount + fee) and always two outputs, the recipient's and a change output to
//! ourselves, which is a zero-value note when the input matches exactly. Every payment thus has
//! the public shape 1 -> 2; output order is random. [`prepare_send_inputs`]
//! (`z0-wallet send --max-inputs N`) spends up to 8 notes when no single note covers the
//! payment, e.g. to build the exact note a bond needs; its input count is public.
//!
//! Fees: the fee is public in the statement, so an unusual fee fingerprints the wallet that chose
//! it. [`FEE_TIERS`] are the standard steps this wallet recommends (`--fee low` etc.);
//! [`parse_fee`] accepts a tier name or an amount and [`is_standard_fee`] lets the caller warn
//! about anything else.
//!
//! Note version 3 chains ([`SendOptions`], docs/short-addresses.md): every statement carries the
//! attachment field. The recipient output can carry a subaddress tag; a payment to the chain's
//! burn address publishes that output's opening in the attachment (a burn: the only way this
//! wallet builds one); and a payment can register this wallet's capability for a short address,
//! which adds the registry burn to the fee.
//!
//! Trust: the wallet uses its own node for the anchor, the paths and the context (the RPC is
//! authenticated and local). The witness is checked locally against that context before proving;
//! a node lying about the context only makes the proof useless, never spends anything else.
//! Privacy: the witness RPC tells the node which note is spent (fine for your own node).

use serde_json::{json, Value};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_relation::{
    burn_capability, encode_private_transport_input, evaluate_transport_payment, key_binding, output_encryption_context, AttachmentEntry, BurnOpening,
    InputWitness, MerklePath, NoteOpening, NoteParameters, NotePolicy, NullifierSecret, OriginKindClaim, OriginRecord, OutputWitness, PaymentAttachment,
    PaymentOutput, PaymentStatement, PaymentWitness, RecipientCapability, RecoveryContext, RelationError, TransportContext, TransportError,
    TransportOriginWitness, WalletKeys, NATIVE_ASSET_ID, NO_SUBADDRESS_TAG, TAGGED_NOTE_VERSION,
};
use zeroize::Zeroizing;

use crate::node::{node_info, NodeInfo, NodeRpc};
use crate::scan::{hex64, Note, PendingSpend, ScanState};
use crate::{fingerprint, format_amount, Wallet, WalletError};

/// Input notes per payment by default ([`prepare_send`]): one, so every payment of this wallet has
/// the same public shape.
pub const MAX_INPUTS: usize = 1;
/// Most input notes of one payment with [`prepare_send_inputs`]: the largest input count with two
/// outputs among the payment-air suites' shapes (1x2, 2x2, 3x2, 4x2). The input count is public.
pub const MAX_MULTI_INPUTS: usize = 8;

/// Input counts that have a pinned payment shape (n -> 2). The mainnet key package (`pa2-main`)
/// pins 1, 2, 3, 4, 6 and 8 inputs; the package (`pa2-v1`) only up to 4, so a larger
/// payment on a dev network is refused by the prover (shape not in the manifest).
pub const INPUT_SHAPES: [usize; 6] = [1, 2, 3, 4, 6, 8];
/// Outputs of every payment this wallet builds (recipient + change, the change possibly zero).
pub const OUTPUTS: usize = 2;

/// Standard fee steps in atoms. Wallets that all use the same few values keep the public fee from
/// fingerprinting them. Fees are currently burned (docs/payments.md); `zero` is the default.
pub const FEE_TIERS: [(&str, u64); 4] = [("zero", 0), ("low", 1_000), ("normal", 10_000), ("high", 100_000)];

/// The fee of a named tier (`zero`, `low`, `normal`, `high`; case-insensitive).
pub fn standard_fee(tier: &str) -> Option<u64> {
    FEE_TIERS.iter().find(|(name, _)| name.eq_ignore_ascii_case(tier.trim())).map(|(_, atoms)| *atoms)
}

/// Whether `fee` is one of [`FEE_TIERS`] (anything else fingerprints the sender).
pub fn is_standard_fee(fee: u64) -> bool {
    FEE_TIERS.iter().any(|(_, atoms)| *atoms == fee)
}

/// A fee given as a tier name or as an amount ("0.00001"); empty means `zero`.
pub fn parse_fee(s: &str) -> Result<u64, WalletError> {
    if s.trim().is_empty() {
        return Ok(0);
    }
    match standard_fee(s) {
        Some(atoms) => Ok(atoms),
        None => parse_amount(s),
    }
}

/// What to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendRequest {
    /// The recipient's `RecipientCapability` bytes (hex in the address book).
    pub recipient: Vec<u8>,
    /// Shown in `pending` (contact label or fingerprint).
    pub label: String,
    /// Atoms to the recipient (> 0).
    pub amount: u64,
    /// Atoms of native fee (the statement carries it; currently burned, docs/payments.md).
    pub fee: u64,
}

/// What a payment on a note version 3 chain can carry besides [`SendRequest`]. The default is a
/// plain payment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendOptions {
    /// Subaddress tag of the recipient output (all zero: none). From a tagged short address
    /// ([`resolve_address`]).
    pub tag: [u8; 4],
    /// Also register this wallet's capability for its short address. The registry burn
    /// (`getinfo.registry.burn`) is added to the fee. With `amount` 0 the payment does only
    /// that (both outputs return to this wallet).
    pub register: bool,
}

/// A payment ready to prove. Holds the private prover input: never log, print or store it.
pub struct PreparedSend {
    /// Canonical public statement bytes.
    pub statement: Vec<u8>,
    /// The prover's input file contents (`{"input":["0x01<hex>"]}`). SECRET witness.
    pub prover_input: Zeroizing<Vec<u8>>,
    /// The context the proof is made against (from the node, checked locally).
    pub context: TransportContext,
    pub reference_height: u64,
    pub valid_until_height: u64,
    pub anchor_height: u64,
    /// Input commitments and nullifiers (hex).
    pub inputs: Vec<String>,
    pub nullifiers: Vec<String>,
    /// Output commitments (hex), in statement order.
    pub outputs: Vec<String>,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub to: String,
    /// The recipient's capability and the recipient output's commitment (hex) and opening
    /// (SECRET-ish: kept by the sender to prove the payment, see `payproof`).
    pub recipient: Vec<u8>,
    pub recipient_commitment: String,
    pub recipient_opening: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PreparedSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSend")
            .field("reference_height", &self.reference_height)
            .field("anchor_height", &self.anchor_height)
            .field("amount", &self.amount)
            .field("fee", &self.fee)
            .field("change", &self.change)
            .finish_non_exhaustive()
    }
}

/// `submitpayment`'s answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submitted {
    pub id: String,
    pub reference_height: u64,
    pub valid_until_height: u64,
}

/// Parse a Z0 amount ("1.5", "0.00000001", "12") into atoms.
pub fn parse_amount(s: &str) -> Result<u64, WalletError> {
    let s = s.trim().trim_end_matches(crate::TICKER).trim();
    let bad = || WalletError::Format(format!("amount {s:?}: expected Z0 with up to 8 decimals"));
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() && frac.is_empty() || frac.len() > 8 || !whole.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().map_err(|_| bad())? };
    let frac: u64 = if frac.is_empty() { 0 } else { format!("{frac:0<8}").parse().map_err(|_| bad())? };
    whole.checked_mul(crate::ATOMS_PER_COIN).and_then(|a| a.checked_add(frac)).ok_or_else(bad)
}

/// A recipient from the address book (exact label, case-insensitive) or a pasted hex receive
/// identity: (capability bytes, label for display).
pub fn resolve_recipient(book: &crate::AddressBook, chain_id: [u8; 32], text: &str) -> Result<(Vec<u8>, String), WalletError> {
    let t = text.trim();
    if let Some(c) = book.contacts().iter().find(|c| c.label.eq_ignore_ascii_case(t)) {
        let hex_cap = crate::address_book::check_capability(&c.capability, chain_id)?;
        return Ok((hex::decode(hex_cap).expect("canonical hex"), c.label.clone()));
    }
    let hex_cap = crate::address_book::check_capability(t, chain_id)
        .map_err(|e| WalletError::Format(format!("recipient {t:?} is neither a contact label nor a receive identity ({e})")))?;
    // A pasted identity that is in the book is shown with its label.
    let label = book
        .contacts()
        .iter()
        .find(|c| crate::address_book::check_capability(&c.capability, chain_id).ok().as_deref() == Some(hex_cap.as_str()))
        .map(|c| c.label.clone());
    let bytes = hex::decode(hex_cap).expect("canonical hex");
    let label = label.unwrap_or_else(|| fingerprint(&bytes));
    Ok((bytes, label))
}

/// A recipient as the user gives it: `(capability bytes, label, subaddress tag)`. A short
/// address (docs/short-addresses.md) is resolved by the node (`resolveaddress`); the answer is
/// used only if the capability hashes to the address's handle and the registration is final.
/// Anything else is [`resolve_recipient`] (a contact label or a full address), with no tag.
pub fn resolve_address(rpc: &mut dyn NodeRpc, book: &crate::AddressBook, chain_id: [u8; 32], text: &str) -> Result<(Vec<u8>, String, [u8; 4]), WalletError> {
    let t = text.trim();
    if !crate::address::short::is_short_address(t) {
        return resolve_recipient(book, chain_id, t).map(|(c, l)| (c, l, NO_SUBADDRESS_TAG));
    }
    resolve_short_address(rpc, chain_id, t).map(|(c, tag)| (c, crate::address::short_form(t), tag))
}

/// The capability and tag of a short address, from the node's registry (`resolveaddress`):
/// the capability must hash to the address's handle and the registration must be final.
pub fn resolve_short_address(rpc: &mut dyn NodeRpc, chain_id: [u8; 32], text: &str) -> Result<(Vec<u8>, [u8; 4]), WalletError> {
    let t = text.trim();
    let short = crate::address::short::ShortAddress::decode(t, &chain_id)?;
    let v = rpc.call("resolveaddress", json!({ "address": t }))?;
    if v.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(WalletError::Format(format!("short address {t}: not registered on this chain")));
    }
    if v.get("final").and_then(Value::as_bool) != Some(true) {
        return Err(WalletError::Node(format!("short address {t}: its registration is not final yet; try again in a few minutes")));
    }
    let capability = hex::decode(rstr(&v, "capability")?).map_err(|_| WalletError::Format("node: resolveaddress capability is not hex".into()))?;
    if !short.matches(&chain_id, &capability) {
        return Err(WalletError::Node(format!("short address {t}: the node answered an address that does not hash to it; nothing was sent")));
    }
    RecipientCapability::from_bytes(&capability, chain_id).map_err(|e| WalletError::Format(format!("short address {t}: {e:?}")))?;
    Ok((capability, short.tag.unwrap_or(NO_SUBADDRESS_TAG)))
}

/// The registry burn a payment with these options pays (0 without a registration).
fn registration_burn(wallet: &Wallet, info: &NodeInfo, opts: &SendOptions) -> Result<u64, WalletError> {
    if !opts.register {
        return Ok(0);
    }
    let burn = info.registry_burn.filter(|_| info.note_version == TAGGED_NOTE_VERSION).ok_or_else(|| WalletError::Format("this network has no address registry".into()))?;
    if !wallet.is_tagged() {
        return Err(WalletError::Format("only a note version 3 address can be registered".into()));
    }
    if info.height + 1 < info.registry_activation {
        return Err(WalletError::Format(format!("the address registry opens at height {}", info.registry_activation)));
    }
    Ok(burn)
}

/// Whether this wallet's capability is in the node's address registry (`resolveaddress` on
/// its handle; mined, final or not).
pub fn is_registered(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<bool, WalletError> {
    let handle = z0_relation::registry_handle(&wallet.chain_id(), wallet.capability());
    let v = rpc.call("resolveaddress", json!({ "handle": hex::encode(handle) }))?;
    Ok(v.get("found").and_then(Value::as_bool) == Some(true))
}

/// Automatic registration (docs/short-addresses.md 2.3): `Some(burn)` when the payment `req`
/// of this wallet should also register the wallet's capability ([`SendOptions::register`], the
/// registry burn added to the fee). That is when the wallet has a version 3 address, the
/// network's registry is open, the payment is not a burn, no payment of this wallet is waiting
/// to be mined (it may be the registration), the spendable notes cover amount + fee + burn, and
/// the address is not registered yet. Otherwise `None`: the payment goes ahead without it and a
/// later one tries again. Errors are the node's only.
pub fn auto_register(wallet: &Wallet, rpc: &mut dyn NodeRpc, req: &SendRequest) -> Result<Option<u64>, WalletError> {
    if !wallet.is_tagged() {
        return Ok(None);
    }
    let info = node_info(rpc)?;
    let Some(burn) = info.registry_burn.filter(|_| info.note_version == TAGGED_NOTE_VERSION) else {
        return Ok(None);
    };
    let chain = wallet.chain_id();
    if info.chain_id != chain || info.height + 1 < info.registry_activation {
        return Ok(None);
    }
    if RecipientCapability::from_bytes(&req.recipient, chain).is_ok_and(|to| to == burn_capability(chain)) {
        return Ok(None);
    }
    let scan = wallet.scan();
    if scan.pending.iter().any(|p| p.mined_height.is_none()) {
        return Ok(None);
    }
    let spendable = scan.notes.iter().filter(|n| scan.is_spendable(n)).try_fold(0u64, |s, n| s.checked_add(n.amount));
    let need = req.amount.checked_add(req.fee).and_then(|n| n.checked_add(burn));
    if !matches!((spendable, need), (Some(s), Some(n)) if s >= n) {
        return Ok(None);
    }
    Ok((!is_registered(wallet, rpc)?).then_some(burn))
}

/// The smallest spendable note that covers `need` atoms (one input per payment in this version).
pub fn select_input(scan: &ScanState, need: u64) -> Result<Note, WalletError> {
    let spendable: Vec<&Note> = scan.notes.iter().filter(|n| scan.is_spendable(n)).collect();
    if let Some(n) = spendable.iter().filter(|n| n.amount >= need).min_by_key(|n| n.amount) {
        return Ok((*n).clone());
    }
    let total: u64 = spendable.iter().map(|n| n.amount).sum();
    let largest = spendable.iter().map(|n| n.amount).max().unwrap_or(0);
    Err(WalletError::Format(if total >= need {
        format!(
            "no single spendable note covers {} (largest {}, total {}); payments with several inputs are not supported yet",
            format_amount(need),
            format_amount(largest),
            format_amount(total)
        )
    } else {
        format!("insufficient spendable funds: need {}, spendable {}", format_amount(need), format_amount(total))
    }))
}

/// The notes of one payment that cover `need` atoms with at most `max_inputs` inputs: the smallest
/// single note when one covers it (as [`select_input`]), otherwise the fewest largest spendable
/// notes. `max_inputs` <= 1 is exactly [`select_input`].
pub fn select_inputs(scan: &ScanState, need: u64, max_inputs: usize) -> Result<Vec<Note>, WalletError> {
    if max_inputs <= 1 {
        return select_input(scan, need).map(|n| vec![n]);
    }
    if let Ok(n) = select_input(scan, need) {
        return Ok(vec![n]);
    }
    let mut spendable: Vec<&Note> = scan.notes.iter().filter(|n| scan.is_spendable(n) && n.amount > 0).collect();
    spendable.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.commitment.cmp(&b.commitment)));
    let mut sum = 0u64;
    let mut picked = Vec::new();
    for n in spendable.iter().take(max_inputs) {
        sum = sum.saturating_add(n.amount);
        picked.push((*n).clone());
        if sum >= need {
            // Only some input counts have a pinned shape (5 and 7 do not): add the next largest
            // notes until the count is one that has. The extra value returns as change.
            while !INPUT_SHAPES.contains(&picked.len()) {
                match spendable.get(picked.len()) {
                    Some(extra) if picked.len() < max_inputs => picked.push((*extra).clone()),
                    _ => {
                        return Err(WalletError::Format(format!(
                            "this payment needs {} notes, and no payment shape has that many inputs (shapes: 1, 2, 3, 4, 6, 8); allow more inputs or consolidate first (send to yourself)",
                            picked.len()
                        )))
                    }
                }
            }
            return Ok(picked);
        }
    }
    let total: u64 = spendable.iter().map(|n| n.amount).sum();
    Err(WalletError::Format(if total >= need {
        format!(
            "the {} largest spendable notes total {}, less than {}: send their total to yourself first (consolidate), then pay",
            picked.len(),
            format_amount(sum),
            format_amount(need)
        )
    } else {
        format!("insufficient spendable funds: need {}, spendable {}", format_amount(need), format_amount(total))
    }))
}

/// Rebuild a note's opening from what the wallet stored (reward notes: public serial/blinding;
/// payment notes: the decrypted opening, checked with the keys).
///
/// `keys` are the wallet's spending keys. A note paid to a subaddress uses that subaddress's
/// capability and nullifier secret; a staking claim (`Note::key`) its own derived claim keys
/// ([`crate::stake::keys_for_note`]).
pub fn rebuild_opening(wallet: &Wallet, keys: &WalletKeys, note: &Note) -> Result<NoteOpening, WalletError> {
    if let Some((k, cap)) = crate::stake::claim_owner(wallet, keys, note)? {
        return rebuild_opening_for(wallet.chain_id(), wallet.protocol_version(), &cap, k.nullifier_secret(), note);
    }
    let index = wallet.scan().address_index(&note.commitment);
    let raw = wallet.address_capability(index).ok_or_else(|| WalletError::Format(format!("note paid to unknown subaddress {index}")))?;
    let cap = RecipientCapability::from_bytes(&raw, wallet.chain_id()).map_err(|e| WalletError::Keys(format!("capability: {e:?}")))?;
    let nf = crate::subaddress::nullifier_secret(keys.nullifier_secret(), wallet.nullifier_index(index));
    rebuild_opening_for(wallet.chain_id(), wallet.protocol_version(), &cap, &nf, note)
}

/// [`rebuild_opening`] for an explicit address capability and its nullifier secret.
pub fn rebuild_opening_for(chain: [u8; 32], protocol_version: u32, cap: &RecipientCapability, nf: &NullifierSecret, note: &Note) -> Result<NoteOpening, WalletError> {
    let commitment = hex64(&note.commitment, "note commitment")?;
    let opening = match &note.opening {
        None => {
            let arr32 = |s: &str, what: &str| -> Result<[u8; 32], WalletError> {
                hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| WalletError::Format(format!("{what}: expected 32-byte hex")))
            };
            NoteOpening::new_recipient(
                NoteParameters {
                    chain_id: chain,
                    creation_version: protocol_version,
                    asset_id: NATIVE_ASSET_ID,
                    amount: Amount::from_atomic(note.amount),
                    serial: arr32(&note.serial, "serial")?,
                    policy: NotePolicy::Payment,
                },
                cap,
                arr32(&note.blinding, "blinding")?,
            )
            .map_err(|e| WalletError::Format(format!("note opening: {e:?}")))?
        }
        Some(hex_opening) => {
            let bytes = Zeroizing::new(hex::decode(hex_opening).map_err(|_| WalletError::Format("note opening: not hex".into()))?);
            let ctx = RecoveryContext { chain_id: chain, creation_version: protocol_version, expected_commitment: commitment };
            NoteOpening::recover_recipient(&bytes, &ctx, cap, nf).map_err(|e| WalletError::Format(format!("note opening: {e:?}")))?
        }
    };
    if opening.commitment() != commitment {
        return Err(WalletError::Format("stored note does not recompute to its commitment".into()));
    }
    Ok(opening)
}

fn random<const N: usize>() -> Result<[u8; N], WalletError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    Ok(b)
}

fn rfield<'a>(v: &'a Value, k: &str) -> Result<&'a Value, WalletError> {
    v.get(k).ok_or_else(|| WalletError::Format(format!("node witness: missing {k}")))
}

fn ru64(v: &Value, k: &str) -> Result<u64, WalletError> {
    rfield(v, k)?.as_u64().ok_or_else(|| WalletError::Format(format!("node witness: {k} is not a number")))
}

fn rstr<'a>(v: &'a Value, k: &str) -> Result<&'a str, WalletError> {
    rfield(v, k)?.as_str().ok_or_else(|| WalletError::Format(format!("node witness: {k} is not a string")))
}

fn rhex<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], WalletError> {
    hex::decode(rstr(v, k)?).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format(format!("node witness: {k}: expected {N}-byte hex")))
}

fn rsiblings(v: &Value) -> Result<Vec<[u8; 64]>, WalletError> {
    let list = rfield(v, "siblings")?.as_array().ok_or_else(|| WalletError::Format("node witness: siblings".into()))?;
    if list.len() != 32 {
        return Err(WalletError::Format("node witness: expected 32 siblings".into()));
    }
    list.iter().map(|s| s.as_str().ok_or_else(|| WalletError::Format("sibling".into())).and_then(|s| hex64(s, "sibling"))).collect()
}

/// Parse a `context` object from the node.
pub fn parse_context(v: &Value) -> Result<TransportContext, WalletError> {
    Ok(TransportContext {
        chain_id: rhex(v, "chain_id")?,
        protocol_version: u32::try_from(ru64(v, "protocol_version")?).map_err(|_| WalletError::Format("protocol_version".into()))?,
        validation_tag: rhex(v, "validation_tag")?,
        anchor: rhex(v, "anchor")?,
        origin_count: ru64(v, "origin_count")?,
        origin_root: rhex(v, "origin_root")?,
        parent_height: ru64(v, "parent_height")?,
    })
}

/// Nullifiers already spent on the node's best chain or used by a payment in its mempool.
pub fn spent_or_pending(rpc: &mut dyn NodeRpc, nullifiers: &[[u8; 64]]) -> Result<Vec<(bool, bool)>, WalletError> {
    let mut out = Vec::with_capacity(nullifiers.len());
    for chunk in nullifiers.chunks(64) {
        let v = rpc.call("isspent", json!({"nullifiers": chunk.iter().map(hex::encode).collect::<Vec<_>>()}))?;
        let (spent, pending) = (rfield(&v, "spent")?.as_array(), rfield(&v, "pending")?.as_array());
        let (Some(spent), Some(pending)) = (spent, pending) else { return Err(WalletError::Format("isspent answer".into())) };
        if spent.len() != chunk.len() || pending.len() != chunk.len() {
            return Err(WalletError::Format("isspent answer length".into()));
        }
        out.extend(spent.iter().zip(pending).map(|(s, p)| (s.as_bool() == Some(true), p.as_bool() == Some(true))));
    }
    Ok(out)
}

/// Build the payment witness, the statement and the prover input (see the module docs).
pub fn prepare_send(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest) -> Result<PreparedSend, WalletError> {
    prepare_send_inputs(wallet, keys, rpc, req, MAX_INPUTS)
}

/// As [`prepare_send`], spending up to `max_inputs` notes (1..=[`MAX_MULTI_INPUTS`]) when no single
/// note covers amount + fee ([`select_inputs`]). The input count is public in the statement, so a
/// payment with several inputs is told apart from the usual 1 -> 2 shape; the proof suite must
/// have the shape (payment-air: up to 4 -> 2).
pub fn prepare_send_inputs(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, max_inputs: usize) -> Result<PreparedSend, WalletError> {
    prepare_send_with(wallet, keys, rpc, req, max_inputs, &SendOptions::default())
}

/// As [`prepare_send_inputs`] with the options of a note version 3 chain ([`SendOptions`]).
pub fn prepare_send_with(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, max_inputs: usize, opts: &SendOptions) -> Result<PreparedSend, WalletError> {
    if !(1..=MAX_MULTI_INPUTS).contains(&max_inputs) {
        return Err(WalletError::Format(format!("max inputs must be 1..={MAX_MULTI_INPUTS}")));
    }
    let chain = wallet.chain_id();
    let info = node_info(rpc)?;
    if info.chain_id != chain || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    if !info.payments {
        return Err(WalletError::Node("this node does not accept payments (no payment verifier configured)".into()));
    }
    if req.amount == 0 && !opts.register {
        return Err(WalletError::Format("amount must be above zero".into()));
    }
    let burn = registration_burn(wallet, &info, opts)?;
    let need = req.amount.checked_add(req.fee).and_then(|n| n.checked_add(burn)).ok_or_else(|| WalletError::Format("amount + fee overflows".into()))?;
    let notes = select_inputs(wallet.scan(), need, max_inputs)?;
    prepare_send_notes_with(wallet, keys, rpc, req, notes, opts)
}

/// As [`prepare_send_inputs`] with the input notes chosen by the caller (1..=[`MAX_MULTI_INPUTS`]
/// spendable notes, a pinned input count, together covering amount + fee), e.g. a consolidation
/// ([`crate::consolidate`]).
pub fn prepare_send_notes(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, notes: Vec<Note>) -> Result<PreparedSend, WalletError> {
    prepare_send_notes_with(wallet, keys, rpc, req, notes, &SendOptions::default())
}

/// As [`prepare_send_notes`] with the options of a note version 3 chain ([`SendOptions`]).
pub fn prepare_send_notes_with(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, notes: Vec<Note>, opts: &SendOptions) -> Result<PreparedSend, WalletError> {
    if notes.is_empty() || !INPUT_SHAPES.contains(&notes.len()) {
        return Err(WalletError::Format(format!("{} input notes: no payment shape has that many inputs (shapes: 1, 2, 3, 4, 6, 8)", notes.len())));
    }
    if notes.iter().any(|n| !wallet.scan().is_spendable(n)) {
        return Err(WalletError::Format("a chosen input note is not spendable (spent, pending or immature)".into()));
    }
    let chain = wallet.chain_id();
    let info = node_info(rpc)?;
    if info.chain_id != chain || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    if !info.payments {
        return Err(WalletError::Node("this node does not accept payments (no payment verifier configured)".into()));
    }
    if req.amount == 0 && !opts.register {
        return Err(WalletError::Format("amount must be above zero".into()));
    }
    // The statement's fee: the sender's fee and, with a registration, the registry burn.
    let fee = req.fee.checked_add(registration_burn(wallet, &info, opts)?).ok_or_else(|| WalletError::Format("amount + fee overflows".into()))?;
    let need = req.amount.checked_add(fee).ok_or_else(|| WalletError::Format("amount + fee overflows".into()))?;
    if notes.iter().try_fold(0u64, |s, n| s.checked_add(n.amount)).is_none_or(|t| t < need) {
        return Err(WalletError::Format("the chosen notes do not cover amount + fee".into()));
    }
    let own = RecipientCapability::from_bytes(wallet.capability(), chain).map_err(|e| WalletError::Keys(format!("capability: {e:?}")))?;
    let to = RecipientCapability::from_bytes(&req.recipient, chain)
        .map_err(|e| WalletError::Format(format!("recipient is not a receive identity for this network: {e:?}")))?;
    // Notes have the chain's note version, and so must both addresses.
    if own.version() != info.note_version {
        return Err(WalletError::Format(format!(
            "this wallet's address is for note version {} and this network has note version {}: make a new wallet for this network",
            own.version(),
            info.note_version
        )));
    }
    if to.version() != info.note_version {
        return Err(WalletError::Format(format!("the recipient's address is for note version {}; this network has note version {}", to.version(), info.note_version)));
    }
    let tagged_chain = info.note_version == TAGGED_NOTE_VERSION;
    if opts.tag != NO_SUBADDRESS_TAG && !tagged_chain {
        return Err(WalletError::Format("subaddress tags need a note version 3 network".into()));
    }
    // A payment to the burn address is a burn: its output's opening is published.
    let burning = tagged_chain && to == burn_capability(chain);
    if burning && (opts.tag != NO_SUBADDRESS_TAG || opts.register) {
        return Err(WalletError::Format("a burn carries no subaddress tag and no registration".into()));
    }
    // Per input: its opening, its owner keys (a staking claim note is owned by its own derived
    // keys: a fresh capability per claim, never a subaddress, see `crate::stake`) and its
    // nullifier secret (a note paid to a subaddress uses that subaddress's, see `subaddress`).
    let mut openings = Vec::with_capacity(notes.len());
    let mut derived = Vec::with_capacity(notes.len());
    let mut input_nfs = Vec::with_capacity(notes.len());
    let mut nullifiers = Vec::with_capacity(notes.len());
    for note in &notes {
        let opening = rebuild_opening(wallet, keys, note)?;
        let d = crate::stake::keys_for_note(keys, &chain, note)?;
        let input_nf = crate::subaddress::nullifier_secret(d.as_ref().unwrap_or(keys).nullifier_secret(), wallet.nullifier_index(wallet.scan().address_index(&note.commitment)));
        nullifiers.push(opening.nullifier(&input_nf).map_err(|e| WalletError::Keys(format!("nullifier: {e:?}")))?);
        openings.push(opening);
        derived.push(d);
        input_nfs.push(input_nf);
    }
    for state in spent_or_pending(rpc, &nullifiers)? {
        match state {
            (true, _) => return Err(WalletError::Node("the selected note is already spent on the best chain; sync and try again".into())),
            (_, true) => return Err(WalletError::Node("a payment in the node's mempool already spends the selected note".into())),
            _ => {}
        }
    }

    // One consistent answer: anchor, paths and the exact context, all at the node's tip. A
    // public node gets the inputs hidden among decoys (`light`).
    let real: Vec<crate::light::RealInput> =
        openings.iter().zip(&notes).map(|(o, n)| crate::light::RealInput { commitment: o.commitment(), height: n.height, reward: n.is_reward() }).collect();
    let w = crate::light::spend_witness(rpc, &real)?;
    let context = parse_context(rfield(&w, "context")?)?;
    let reference_height = ru64(&w, "reference_height")?;
    if context.chain_id != chain || context.protocol_version != wallet.protocol_version() || context.parent_height != reference_height {
        return Err(WalletError::Format("node witness: context does not match this wallet's chain or the reference height".into()));
    }
    let items = rfield(&w, "inputs")?.as_array().filter(|a| a.len() == notes.len()).ok_or_else(|| WalletError::Format("node witness: inputs".into()))?;
    let mut memberships = Vec::with_capacity(notes.len());
    let mut origins = Vec::with_capacity(notes.len());
    for ((item, note), opening) in items.iter().zip(&notes).zip(&openings) {
        let commitment = opening.commitment();
        if rhex::<64>(item, "commitment")? != commitment {
            return Err(WalletError::Format("node witness: answered a different commitment".into()));
        }
        let np = rfield(item, "note_path")?;
        memberships.push(MerklePath::new(ru64(np, "leaf_index")?, rsiblings(np)?).map_err(|e| WalletError::Format(format!("note path: {e:?}")))?);
        let og = rfield(item, "origin")?;
        let reward = match rstr(og, "kind")? {
            "reward" => true,
            "ordinary" => false,
            k => return Err(WalletError::Format(format!("node witness: origin kind {k}"))),
        };
        if ru64(og, "height")? != note.height || reward != note.is_reward() {
            return Err(WalletError::Format("node witness: origin record does not match the note's height or kind".into()));
        }
        let record = OriginRecord::new(
            chain,
            commitment,
            u16::try_from(ru64(og, "note_version")?).map_err(|_| WalletError::Format("note_version".into()))?,
            u32::try_from(ru64(og, "creation_protocol")?).map_err(|_| WalletError::Format("creation_protocol".into()))?,
            context.validation_tag,
            note.height,
            if reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary },
        );
        origins.push(TransportOriginWitness::new(record, ru64(og, "index")?, rsiblings(og)?).map_err(|e| WalletError::Format(format!("origin path: {e:?}")))?);
    }
    let input_total = notes.iter().try_fold(0u64, |s, n| s.checked_add(n.amount)).ok_or_else(|| WalletError::Format("input total overflows".into()))?;

    // Outputs: the recipient, and change to ourselves (a zero-value note when there is none, so
    // the shape is always 1 -> 2); random order.
    let change = input_total - need;
    let mut targets: Vec<(&RecipientCapability, u64, [u8; 4])> = vec![(&to, req.amount, opts.tag), (&own, change, NO_SUBADDRESS_TAG)];
    let mut recipient_pos = 0;
    if random::<1>()?[0] & 1 == 1 {
        targets.swap(0, 1);
        recipient_pos = 1;
    }
    let mut recipient_output = (String::new(), Zeroizing::new(Vec::new()));
    let (pv, tag) = (context.protocol_version, context.validation_tag);
    let mut outputs = Vec::new();
    let mut output_witnesses = Vec::new();
    let mut entries = Vec::new();
    if opts.register {
        entries.push(AttachmentEntry::Registration(own.clone()));
    }
    for (j, (cap, amount, subaddress)) in targets.iter().enumerate() {
        let (serial, blinding): ([u8; 32], [u8; 32]) = (random()?, random()?);
        let parameters = NoteParameters { chain_id: chain, creation_version: pv, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(*amount), serial, policy: NotePolicy::Payment };
        let opening = if *subaddress == NO_SUBADDRESS_TAG { NoteOpening::new_recipient(parameters, cap, blinding) } else { NoteOpening::new_recipient_tagged(parameters, cap, blinding, *subaddress) }
            .map_err(|e| WalletError::Format(format!("output note: {e:?}")))?;
        let c = opening.commitment();
        if j == recipient_pos {
            recipient_output = (hex::encode(c), opening.private_opening_bytes());
            if burning {
                let burn = BurnOpening { output_index: j as u8, amount: *amount, serial, blinding };
                if burn.commitment(chain, pv).ok() != Some(c) {
                    return Err(WalletError::Format("burn opening does not recompute to its output".into()));
                }
                entries.push(AttachmentEntry::Burn(burn));
            }
        }
        let ctx = output_encryption_context(chain, pv, tag, j as u32, &c).map_err(|e| WalletError::Format(format!("{e:?}")))?;
        let (envelope, encryption) =
            seal_for_relation(cap.recipient_public_key(), &ctx, &opening.private_opening_bytes()).map_err(|e| WalletError::Keys(format!("output encryption: {e:?}")))?;
        outputs.push(PaymentOutput { commitment: c, envelope });
        output_witnesses.push(OutputWitness { opening, recipient_public_key: cap.recipient_public_key().to_vec(), encryption });
    }
    let statement = PaymentStatement {
        chain_id: chain,
        protocol_version: pv,
        validation_tag: tag,
        anchor: context.anchor,
        input_nullifiers: nullifiers.clone(),
        outputs,
        native_fee: Amount::from_atomic(fee),
        // A note version 3 chain takes only statements with the attachment field (empty: no
        // entries).
        attachment: match (tagged_chain, entries.is_empty()) {
            (false, _) => None,
            (true, true) => Some(Vec::new()),
            (true, false) => Some(PaymentAttachment::new(chain, entries).map_err(|e| WalletError::Format(format!("attachment: {e:?}")))?.to_bytes()),
        },
    };
    let message = statement.authorization_message().map_err(|e| WalletError::Format(format!("{e:?}")))?;
    let auth = statement.authorization_context().map_err(|e| WalletError::Format(format!("{e:?}")))?;
    let output_commitments: Vec<String> = statement.outputs.iter().map(|o| hex::encode(o.commitment)).collect();
    let mut inputs = Vec::with_capacity(notes.len());
    for (((opening, d), input_nf), membership) in openings.into_iter().zip(&derived).zip(input_nfs).zip(memberships) {
        let owner = d.as_ref().unwrap_or(keys).authorization_key();
        let authorization = owner.sign(&auth, &message).map_err(|e| WalletError::Keys(format!("signature: {e:?}")))?;
        inputs.push(InputWitness { opening, nullifier_secret: input_nf, membership, owner_public_key: owner.public_key(), authorization });
    }
    let witness = PaymentWitness { inputs, outputs: output_witnesses };
    let bytes = encode_private_transport_input(&statement, &context, &witness, &origins).map_err(|e| WalletError::Format(format!("prover input: {e:?}")))?;
    // The pinned relation, natively: a witness it refuses would waste a 20-minute proof.
    match evaluate_transport_payment(&bytes, &context) {
        Ok(_) => {}
        // A d2 owner key binding (version 3 capability under a pa2-d2 suite) is not one the
        // native relation can recompute: it knows `SHA3-512(pk)` only, and stops there. The
        // prover checks the binding and everything after it.
        Err(TransportError::Relation(RelationError::OwnerKeyMismatch)) if key_binding(&keys.authorization_key().public_key()).ok() != Some(own.owner_key_binding()) => {}
        Err(e) => return Err(WalletError::Format(format!("the payment witness does not pass the relation locally: {e:?}"))),
    }
    let mut prover_input = Zeroizing::new(Vec::with_capacity(bytes.len() * 2 + 32));
    prover_input.extend_from_slice(b"{\"input\":[\"0x01");
    let mut hexbuf = Zeroizing::new(vec![0u8; bytes.len() * 2]);
    hex::encode_to_slice(&*bytes, &mut hexbuf).map_err(|_| WalletError::Format("hex".into()))?;
    prover_input.extend_from_slice(&hexbuf);
    prover_input.extend_from_slice(b"\"]}");
    Ok(PreparedSend {
        statement: statement.canonical_bytes().map_err(|e| WalletError::Format(format!("{e:?}")))?,
        prover_input,
        context,
        reference_height,
        valid_until_height: ru64(&w, "valid_until_height")?,
        anchor_height: ru64(&w, "anchor_height")?,
        inputs: notes.iter().map(|n| n.commitment.clone()).collect(),
        nullifiers: nullifiers.iter().map(hex::encode).collect(),
        outputs: output_commitments,
        amount: req.amount,
        fee,
        change,
        to: if req.label.is_empty() { fingerprint(&req.recipient) } else { req.label.clone() },
        recipient: req.recipient.clone(),
        recipient_commitment: recipient_output.0,
        recipient_opening: recipient_output.1,
    })
}

/// Hand the proven payment to the node (`submitpayment` at the prepared reference height).
pub fn submit(rpc: &mut dyn NodeRpc, prepared: &PreparedSend, proof: &[u8]) -> Result<Submitted, WalletError> {
    submit_suite(rpc, prepared, proof, z0_ledger::DEFAULT_PROOF_SUITE)
}

/// As [`submit`] for a proof of payment suite `suite` (1 = the OpenVM suite, sent
/// without `proof_suite`; others add it).
pub fn submit_suite(rpc: &mut dyn NodeRpc, prepared: &PreparedSend, proof: &[u8], suite: u16) -> Result<Submitted, WalletError> {
    let mut params = json!({"statement_hex": hex::encode(&prepared.statement), "proof_hex": hex::encode(proof), "reference_height": prepared.reference_height});
    if suite != z0_ledger::DEFAULT_PROOF_SUITE {
        params["proof_suite"] = json!(suite);
    }
    let v = rpc.call("submitpayment", params)?;
    Ok(Submitted { id: rstr(&v, "id")?.to_string(), reference_height: ru64(&v, "reference_height")?, valid_until_height: ru64(&v, "valid_until_height")? })
}

/// Lock the input note until the payment is mined or expires, and remember its nullifier. The
/// caller saves the wallet.
pub fn record_pending(wallet: &mut Wallet, prepared: &PreparedSend, submitted: &Submitted, now_unix: u64) {
    let scan = wallet.scan_mut();
    for (c, n) in prepared.inputs.iter().zip(&prepared.nullifiers) {
        scan.nullifiers.insert(c.clone(), n.clone());
    }
    scan.pending.push(PendingSpend {
        id: submitted.id.clone(),
        inputs: prepared.inputs.clone(),
        nullifiers: prepared.nullifiers.clone(),
        outputs: prepared.outputs.clone(),
        amount: prepared.amount,
        fee: prepared.fee,
        change: prepared.change,
        to: prepared.to.clone(),
        reference_height: submitted.reference_height,
        valid_until_height: submitted.valid_until_height,
        created_unix: now_unix,
        mined_height: None,
    });
    if !prepared.recipient_commitment.is_empty() {
        scan.sent.push(crate::scan::SentPayment {
            id: submitted.id.clone(),
            commitment: prepared.recipient_commitment.clone(),
            opening: hex::encode(&*prepared.recipient_opening),
            recipient: hex::encode(&prepared.recipient),
            to: prepared.to.clone(),
            amount: prepared.amount,
            fee: prepared.fee,
            inputs: prepared.inputs.clone(),
            change_outputs: prepared.outputs.iter().filter(|c| **c != prepared.recipient_commitment).cloned().collect(),
            created_unix: now_unix,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn final_payment_notes(amounts: &[u64]) -> ScanState {
        let mut s = ScanState::default();
        s.finalized = 100;
        for (i, a) in amounts.iter().enumerate() {
            s.notes.push(Note {
                height: 1,
                block_id: String::new(),
                index: i as u32,
                role: crate::NoteRole::Payment,
                amount: *a,
                commitment: format!("{i:0128x}"),
                serial: String::new(),
                blinding: String::new(),
                opening: None,
                spent_height: None,
                key: None,
            });
        }
        s
    }

    #[test]
    fn several_inputs_only_when_asked_and_needed() {
        let s = final_payment_notes(&[10, 30, 20, 0, 5]);
        let amounts = |v: Vec<Note>| v.iter().map(|n| n.amount).collect::<Vec<_>>();
        // One note covers it: the smallest such note, whatever the limit (the default shape).
        assert_eq!(amounts(select_inputs(&s, 15, 4).unwrap()), vec![20]);
        assert_eq!(amounts(select_inputs(&s, 15, 1).unwrap()), amounts(vec![select_input(&s, 15).unwrap()]));
        // No single note: 1 input refuses as before; more inputs take the fewest largest notes.
        assert!(select_inputs(&s, 45, 1).is_err());
        assert_eq!(amounts(select_inputs(&s, 45, 4).unwrap()), vec![30, 20]);
        assert_eq!(amounts(select_inputs(&s, 65, 4).unwrap()), vec![30, 20, 10, 5]);
        // Zero-value notes are never inputs; more than the limit or the total is refused.
        assert!(select_inputs(&s, 60, 2).unwrap_err().to_string().contains("consolidate"));
        assert!(select_inputs(&s, 66, 4).unwrap_err().to_string().contains("insufficient"));
    }

    #[test]
    fn input_counts_follow_the_pinned_shapes() {
        // Eight notes of 10: paying 45 needs 5 notes, which has no shape, so a 6th is added.
        let s = final_payment_notes(&[10; 8]);
        assert_eq!(select_inputs(&s, 45, 8).unwrap().len(), 6);
        // 65 needs 7 notes: rounded up to 8.
        assert_eq!(select_inputs(&s, 65, 8).unwrap().len(), 8);
        // Counts that have a shape are used as they are.
        assert_eq!(select_inputs(&s, 55, 8).unwrap().len(), 6);
        assert_eq!(select_inputs(&s, 35, 8).unwrap().len(), 4);
        // 5 notes are needed but the limit (or the wallet) has no 6th: refused with advice.
        assert!(select_inputs(&s, 45, 5).unwrap_err().to_string().contains("no payment shape"));
        let five = final_payment_notes(&[10; 5]);
        assert!(select_inputs(&five, 45, 8).unwrap_err().to_string().contains("no payment shape"));
    }

    #[test]
    fn amounts_parse() {
        assert_eq!(parse_amount("1").unwrap(), 100_000_000);
        assert_eq!(parse_amount("1.5").unwrap(), 150_000_000);
        assert_eq!(parse_amount("0.00000001").unwrap(), 1);
        assert_eq!(parse_amount(".25 Z0").unwrap(), 25_000_000);
        for bad in ["", ".", "1.000000001", "-1", "1e3", "1,5", "184467440737.09551616"] {
            assert!(parse_amount(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fee_tiers() {
        assert_eq!(parse_fee("").unwrap(), 0);
        assert_eq!(parse_fee("Normal").unwrap(), 10_000);
        assert_eq!(parse_fee("high").unwrap(), 100_000);
        assert_eq!(parse_fee("0.00001").unwrap(), 1_000);
        assert_eq!(parse_fee("0.00000003").unwrap(), 3);
        assert!(parse_fee("cheap").is_err());
        assert!(FEE_TIERS.iter().all(|(n, a)| standard_fee(n) == Some(*a) && is_standard_fee(*a)));
        assert!(!is_standard_fee(3));
        assert!(FEE_TIERS.windows(2).all(|w| w[0].1 < w[1].1));
    }
}

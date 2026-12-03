//! A small dev network for explorer tests and the demo: an embedded z0d with easy SHA256d PoW and
//! the context-bound TEST DOUBLE payment verifier, some blocks and some hand-built payments.
#![allow(dead_code)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_ledger::PaymentProofVerifier;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, U320};
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::{output_encryption_context, TransportContext, NoteOpening, NoteParameters, NotePolicy, PaymentOutput, PaymentStatement, RecipientCapability, NATIVE_ASSET_ID};
use z0_wallet::node::unwrap_response;
use z0_wallet::{NodeRpc, WalletError};

pub const T0: u64 = 1_900_000_000;

pub struct ContextBound;
pub fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}
impl PaymentProofVerifier for ContextBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

pub struct Shared(pub Arc<Mutex<Node>>);
impl NodeRpc for Shared {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        unwrap_response(rpc::handle(&self.0, &json!({"method": method, "params": params})))
    }
}

pub fn open(dir: &Path, genesis_time: u64) -> Arc<Mutex<Node>> {
    let mut p = NetworkParams::dev(genesis_time);
    p.sha256d_target_bits = 255;
    p.qpow_target_bits = 255;
    Arc::new(Mutex::new(Node::open_with_verifier(dir, p, Arc::new(ContextBound)).unwrap().0))
}

/// Mine one block paying `payout`, `spacing` seconds after the previous one.
pub fn mine(node: &Mutex<Node>, payout: &str, genesis_time: u64, spacing: u64) -> usize {
    let mut n = node.lock().unwrap();
    let time = genesis_time + spacing * (n.height() + 1);
    let t = n.template(ProofFamily::Sha256dAuxPow, payout, time).unwrap();
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    let k = t.body.payments.len();
    n.submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap();
    k
}

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Value {
    let r = rpc::handle(node, &json!({"method": method, "params": params}));
    assert!(r.get("error").is_none(), "{method}: {r}");
    r["result"].clone()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

/// Admit one hand-built payment (random input nullifier, outputs to `caps`) to the mempool.
/// Returns its output (commitment, opening bytes).
pub fn submit_payment(node: &Mutex<Node>, caps: &[(Vec<u8>, u64)], fee: u64) -> Vec<([u8; 64], Vec<u8>)> {
    let tip = node.lock().unwrap().height();
    let anchor = call(node, "getanchors", json!({"count": 1}))["anchors"][0]["root"].as_str().unwrap().to_string();
    let ctx = z0_wallet::send::parse_context(&call(node, "getpaymentcontext", json!({"anchor": anchor, "reference_height": tip}))["context"]).unwrap();
    let (mut outs, mut made) = (Vec::new(), Vec::new());
    for (j, (cap, amount)) in caps.iter().enumerate() {
        let cap = RecipientCapability::from_bytes(cap, ctx.chain_id).unwrap();
        let o = NoteOpening::new_recipient(
            NoteParameters { chain_id: ctx.chain_id, creation_version: ctx.protocol_version, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(*amount), serial: random(), policy: NotePolicy::Payment },
            &cap,
            random(),
        )
        .unwrap();
        let c = o.commitment();
        let e = output_encryption_context(ctx.chain_id, ctx.protocol_version, ctx.validation_tag, j as u32, &c).unwrap();
        let (envelope, _) = seal_for_relation(cap.recipient_public_key(), &e, &o.private_opening_bytes()).unwrap();
        outs.push(PaymentOutput { commitment: c, envelope });
        made.push((c, o.private_opening_bytes().to_vec()));
    }
    let s = PaymentStatement {
        chain_id: ctx.chain_id,
        protocol_version: ctx.protocol_version,
        validation_tag: ctx.validation_tag,
        anchor: ctx.anchor,
        input_nullifiers: vec![random()],
        outputs: outs,
        native_fee: Amount::from_atomic(fee),
        attachment: None,
    };
    let bytes = s.canonical_bytes().unwrap();
    call(node, "submitpayment", json!({"statement_hex": hex::encode(&bytes), "proof_hex": hex::encode(proof_for(&bytes, &ctx)), "reference_height": tip}));
    made
}

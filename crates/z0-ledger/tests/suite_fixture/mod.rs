//! Shared by the pre-suite fixture generator and `suites.rs`: the context-bound test verifier,
//! an accept-all reward policy, statements with real sealed envelopes, and the fixture format.
#![allow(dead_code)]

use sha3::{Digest, Sha3_512};
use z0_core::Amount;
use z0_crypto::seal;
use z0_ledger::{encode_context, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_relation::{output_encryption_context, Digest64, TransportContext, PaymentOutput, PaymentStatement, WalletKeys};

pub const CHAIN: [u8; 32] = [0x31; 32];
pub const TAG: [u8; 32] = [0x42; 32];
pub const PROTOCOL: u32 = 1;

pub fn params() -> ChainParams {
    ChainParams { chain_id: CHAIN, protocol_version: PROTOCOL, validation_tag: TAG, anchor_window: 100, payment_window: 100 }
}

/// Accepts a proof iff it equals SHA3-512(tag || statement || encode_context(context)).
pub struct BoundVerifier(pub &'static [u8]);

pub fn bound_proof(tag: &[u8], statement: &[u8], context: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(tag);
    h.update(statement);
    h.update(encode_context(context));
    h.finalize().to_vec()
}

impl PaymentProofVerifier for BoundVerifier {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String> {
        if proof == bound_proof(self.0, statement, context).as_slice() {
            Ok(())
        } else {
            Err("proof not bound to ledger context".into())
        }
    }
}

pub const SUITE1_TAG: &[u8] = b"z0.ledger.test-proof";

pub struct AcceptRewards;
impl RewardPolicy for AcceptRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

pub fn header(n: u64) -> [u8; 64] {
    let mut h = [0u8; 64];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[8] = 0xAB;
    h
}

pub fn nul(n: u8) -> Digest64 {
    let mut d = [0xF0; 64];
    d[0] = n;
    d
}

pub fn statement(anchor: Digest64, nullifiers: &[Digest64], outputs: &[Digest64], fee: u64) -> Vec<u8> {
    let key = WalletKeys::generate().unwrap().recipient_key().public_key().to_vec();
    let outputs = outputs
        .iter()
        .enumerate()
        .map(|(j, c)| {
            let ctx = output_encryption_context(CHAIN, PROTOCOL, TAG, j as u32, c).unwrap();
            PaymentOutput { commitment: *c, envelope: seal(&key, &ctx, &[7u8; 410]).unwrap() }
        })
        .collect();
    PaymentStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        input_nullifiers: nullifiers.to_vec(),
        outputs,
        native_fee: Amount::from_atomic(fee),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap()
}

/// One block of the fixture: parent, height, canonical body bytes (`encode_body`), block id.
pub struct FixtureBlock {
    pub parent: [u8; 64],
    pub height: u64,
    pub body: Vec<u8>,
    pub id: [u8; 64],
}

pub struct Fixture {
    pub blocks: Vec<FixtureBlock>,
    pub finalize: u64,
    pub state_digest: [u8; 64],
    pub journal: Vec<u8>,
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_be_bytes());
    out.extend_from_slice(b);
}

pub fn encode_fixture(f: &Fixture) -> Vec<u8> {
    let mut out = b"z0.ledger.pre-suites-fixture.v1".to_vec();
    out.extend_from_slice(&(f.blocks.len() as u32).to_be_bytes());
    for b in &f.blocks {
        out.extend_from_slice(&b.parent);
        out.extend_from_slice(&b.height.to_be_bytes());
        put(&mut out, &b.body);
        out.extend_from_slice(&b.id);
    }
    out.extend_from_slice(&f.finalize.to_be_bytes());
    out.extend_from_slice(&f.state_digest);
    put(&mut out, &f.journal);
    out
}

pub fn decode_fixture(bytes: &[u8]) -> Fixture {
    let magic = b"z0.ledger.pre-suites-fixture.v1";
    assert_eq!(&bytes[..magic.len()], magic);
    let mut at = magic.len();
    let mut take = |n: usize| {
        let s = &bytes[at..at + n];
        at += n;
        s
    };
    let n = u32::from_be_bytes(take(4).try_into().unwrap()) as usize;
    let mut blocks = vec![];
    for _ in 0..n {
        let parent = take(64).try_into().unwrap();
        let height = u64::from_be_bytes(take(8).try_into().unwrap());
        let len = u64::from_be_bytes(take(8).try_into().unwrap()) as usize;
        let body = take(len).to_vec();
        let id = take(64).try_into().unwrap();
        blocks.push(FixtureBlock { parent, height, body, id });
    }
    let finalize = u64::from_be_bytes(take(8).try_into().unwrap());
    let state_digest = take(64).try_into().unwrap();
    let len = u64::from_be_bytes(take(8).try_into().unwrap()) as usize;
    let journal = take(len).to_vec();
    Fixture { blocks, finalize, state_digest, journal }
}

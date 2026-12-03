//! Codec / version / maturity / conservation checks of a 1 -> 2 payment, on real note openings
//! and origin records built with z0-relation, against the v1 rules.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use payment_air::{
    checks::{build_checks, opening, record, register_checks, ChecksSpec},
    engine,
    ntt::range_bus,
    program::{build, evaluate, Program, Witness},
    prove_raw, F,
};
use z0_core::Amount;
use z0_relation::{NoteOpening, NoteParameters, NotePolicy, OriginKindClaim, OriginRecord, WalletKeys, NATIVE_ASSET_ID};

const CHAIN: [u8; 32] = [0x31; 32];

fn note(amount: u64, asset: [u8; 32], version: u32) -> Vec<u8> {
    let w = WalletKeys::generate().unwrap();
    NoteOpening::new_recipient(
        NoteParameters { chain_id: CHAIN, creation_version: version, asset_id: asset, amount: Amount::from_atomic(amount), serial: [7; 32], policy: NotePolicy::Payment },
        &w.recipient_capability(CHAIN).unwrap(),
        [9; 32],
    )
    .unwrap()
    .private_opening_bytes()
    .to_vec()
}

fn rec(height: u64, reward: bool) -> Vec<u8> {
    OriginRecord::new(CHAIN, [1; 64], 2, 1, [0x53; 32], height, if reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary })
        .private_record()
        .to_vec()
}

struct Case {
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Vec<u8>>,
    records: Vec<Vec<u8>>,
    protocol: u32,
    fee: u64,
    parent: u64,
}

fn accepted(c: &Case) -> bool {
    let mut p = Program::new();
    let ins: Vec<_> = c.inputs.iter().map(|_| p.blob(opening::LEN)).collect();
    let outs: Vec<_> = c.outputs.iter().map(|_| p.blob(opening::LEN)).collect();
    let recs: Vec<_> = c.records.iter().map(|_| p.blob(record::LEN)).collect();
    let (pv, fee, t0, t1, t1v) = (p.public(4), p.public(8), p.public(8), p.public(8), p.public(1));
    let spec = ChecksSpec { inputs: ins.clone(), outputs: outs.clone(), records: recs.clone(), protocol_version: (pv, 0), fee: (fee, 0), t0: (t0, 0), t1: (t1, 0), t1v: (t1v, 0) };
    register_checks(&mut p, &spec);
    let mut w = Witness::default();
    for (o, b) in ins.iter().zip(&c.inputs).chain(outs.iter().zip(&c.outputs)).chain(recs.iter().zip(&c.records)) {
        w.bytes.insert(*o, b.clone());
    }
    w.bytes.insert(pv, c.protocol.to_be_bytes().to_vec());
    w.bytes.insert(fee, c.fee.to_be_bytes().to_vec());
    // verifier-side thresholds
    let cand = c.parent.checked_add(1);
    let thr1 = cand.and_then(|x| x.checked_sub(10_080));
    w.bytes.insert(t0, c.parent.to_be_bytes().to_vec());
    w.bytes.insert(t1, thr1.unwrap_or(0).to_be_bytes().to_vec());
    w.bytes.insert(t1v, vec![thr1.is_some() as u8]);
    let nat = evaluate(&p, &w);
    let built = build(&p, &nat);
    let rc = VariableRangeCheckerChip::new(range_bus());
    let (a, t) = build_checks(&spec, &nat.vals, &rc);
    let (mut airs, mut traces) = (built.airs, built.traces);
    airs.extend(a);
    traces.extend(t);
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    match catch_unwind(AssertUnwindSafe(|| prove_raw(&engine(20), airs, traces))) {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            eprintln!("refused: {e}");
            false
        }
        Err(_) => {
            eprintln!("refused: prover panicked");
            false
        }
    }
}

fn base() -> Case {
    Case {
        inputs: vec![note(1000, NATIVE_ASSET_ID, 1)],
        outputs: vec![note(600, NATIVE_ASSET_ID, 1), note(397, NATIVE_ASSET_ID, 1)],
        records: vec![rec(50, false)],
        protocol: 1,
        fee: 3,
        parent: 10_179,
    }
}

#[test]
fn valid_payment_checks_prove() {
    assert!(accepted(&base()));
}

#[test]
fn conservation_and_assets() {
    let mut c = base();
    c.fee = 4; // 1000 != 600 + 397 + 4
    assert!(!accepted(&c), "sum mismatch");
    let mut c = base();
    c.outputs[1] = note(397, [5; 32], 1); // nonzero output in another asset
    assert!(!accepted(&c), "asset mismatch");
    // v1 skips zero amounts: a zero output in another asset is fine
    let mut c = base();
    c.outputs[0] = note(0, [5; 32], 1);
    c.outputs[1] = note(997, NATIVE_ASSET_ID, 1);
    assert!(accepted(&c), "zero-amount output in another asset");
    // fee must be native: a non-native input with a nonzero fee does not balance per asset
    let mut c = base();
    c.inputs[0] = note(1000, [6; 32], 1);
    c.outputs[0] = note(600, [6; 32], 1);
    c.outputs[1] = note(397, [6; 32], 1);
    assert!(!accepted(&c), "nonzero fee with a non-native input");
    // u64 boundary: input = u64::MAX exactly
    let mut c = base();
    c.inputs[0] = note(u64::MAX, NATIVE_ASSET_ID, 1);
    c.outputs[0] = note(u64::MAX - 10, NATIVE_ASSET_ID, 1);
    c.outputs[1] = note(7, NATIVE_ASSET_ID, 1);
    assert!(accepted(&c), "u64::MAX balance");
}

#[test]
fn version_and_codec() {
    let mut c = base();
    c.inputs[0] = note(1000, NATIVE_ASSET_ID, 2); // creation_version 2 > protocol 1
    assert!(!accepted(&c));
    let mut c = base();
    c.inputs[0][opening::POLICY] = 1; // not a payment note
    assert!(!accepted(&c));
    let mut c = base();
    c.outputs[0][10] ^= 1; // domain byte
    assert!(!accepted(&c));
}

#[test]
fn maturity() {
    let mut c = base();
    c.records[0] = rec(10_179, false); // ordinary created at the parent: fine
    assert!(accepted(&c));
    c.records[0] = rec(10_180, false); // after the parent
    assert!(!accepted(&c));
    c.records[0] = rec(100, true); // reward, age 10_080: mature
    assert!(accepted(&c));
    c.records[0] = rec(101, true); // reward, age 10_079: immature
    assert!(!accepted(&c));
    let mut c = base();
    c.parent = 5000;
    c.records[0] = rec(1, true); // candidate < 10_080: no reward is mature
    assert!(!accepted(&c));
    let mut c = base();
    c.records[0][record::KIND] = 2; // invalid class byte
    assert!(!accepted(&c));
}

#[test]
fn multi_input_multi_asset() {
    const B: [u8; 32] = [5; 32];
    // 3 inputs (native, B, native) -> 3 outputs (B, native, native) + fee 3
    let mk = |o: [u64; 3], fee: u64, oa: [[u8; 32]; 3]| Case {
        inputs: vec![note(1000, NATIVE_ASSET_ID, 1), note(500, B, 1), note(20, NATIVE_ASSET_ID, 1)],
        outputs: (0..3).map(|j| note(o[j], oa[j], 1)).collect(),
        records: vec![rec(50, false), rec(60, true), rec(70, false)],
        protocol: 1,
        fee,
        parent: 10_179,
    };
    let oa = [B, NATIVE_ASSET_ID, NATIVE_ASSET_ID];
    let mut c = mk([500, 1000, 17], 3, oa);
    c.records[1] = rec(99, true); // reward at age 10_081
    assert!(accepted(&c), "balanced per asset");
    assert!(!accepted(&mk([499, 1000, 18], 3, oa)), "per-asset totals moved by one unit");
    assert!(!accepted(&mk([500, 1000, 17], 3, [NATIVE_ASSET_ID, B, NATIVE_ASSET_ID])), "output assets swapped");
    let mut c = mk([500, 1000, 17], 3, oa);
    c.records[1] = rec(99, true);
    c.records[2] = rec(10_180, false); // input 2 origin after the parent
    assert!(!accepted(&c), "third input maturity");
    let mut c = mk([500, 1000, 17], 3, oa);
    c.records[1] = rec(99, true);
    c.inputs[2] = note(20, NATIVE_ASSET_ID, 2);
    assert!(!accepted(&c), "third input version");
    // u64 overflow of a per-asset input total (each note fits, the sum does not)
    let c = Case {
        inputs: vec![note(u64::MAX - 1, NATIVE_ASSET_ID, 1), note(2, NATIVE_ASSET_ID, 1)],
        outputs: vec![note(u64::MAX, NATIVE_ASSET_ID, 1), note(1, NATIVE_ASSET_ID, 1)],
        records: vec![rec(50, false), rec(50, false)],
        protocol: 1,
        fee: 0,
        parent: 10_179,
    };
    assert!(!accepted(&c), "input total reaches 2^64");
}

//! Differential and negative tests for the sponge (SHA3-512, SHA3-256, SHAKE128, SHAKE256) with
//! the assembler / blob / digest-bytes bus layer and the shared Keccak-f AIR.

mod common;

use common::{accepted, air_index};
use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
use payment_air::{
    program::{evaluate, Program, Witness},
    programs::hash_messages,
    sponge::{
        digests_from_trace, recompute_rows, SpongeLayout, RATE_SHA3_256, RATE_SHA3_512, RATE_SHAKE128,
        RATE_SHAKE256, SHA3_DOMAIN, SHAKE_DOMAIN,
    },
    F,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

fn random_bytes(rng: &mut StdRng, n: usize) -> Vec<u8> {
    (0..n).map(|_| rng.random()).collect()
}

fn witness(objs: &[u32], msgs: &[Vec<u8>]) -> Witness {
    let mut w = Witness::default();
    for (o, m) in objs.iter().zip(msgs) {
        w.bytes.insert(*o, m.clone());
    }
    w
}

#[test]
fn sha3_512_matches_reference() {
    let mut rng = StdRng::seed_from_u64(0x5ea3);
    let mut msgs = vec![vec![], vec![0u8; 71], vec![1u8; 72], vec![2u8; 143], vec![3u8; 144]];
    for _ in 0..30 {
        let n = rng.random_range(0..=700);
        msgs.push(random_bytes(&mut rng, n));
    }
    // relation-shaped: ML-DSA-87 key, framed opening, Merkle node, framed statement
    for n in [2592, 474, 210, 4562] {
        msgs.push(random_bytes(&mut rng, n));
    }
    let lens: Vec<usize> = msgs.iter().map(Vec::len).collect();
    let (p, ins, outs) = hash_messages(RATE_SHA3_512, SHA3_DOMAIN, &lens, 1);
    let n = evaluate(&p, &witness(&ins, &msgs));
    for (m, o) in msgs.iter().zip(&outs) {
        assert_eq!(&n.vals[*o as usize][..64], Sha3_512::digest(m).as_slice(), "len {}", m.len());
    }
    // also read straight from the sponge trace columns
    let b = payment_air::program::build(&p, &n);
    let st = &b.traces[air_index(&b, "sponge_r9")].0;
    let from_trace = digests_from_trace(SpongeLayout { rate_lanes: 9 }, st, 64);
    for (m, d) in msgs.iter().zip(&from_trace) {
        assert_eq!(d.as_slice(), Sha3_512::digest(m).as_slice());
    }
    assert!(accepted(&p, &n, |_| {}));
}

/// SHA3-256, SHAKE256 (3 output blocks) and SHAKE128 (4 output blocks) in one proof: three
/// sponge AIRs (two rates) sharing one Keccak-f AIR.
#[test]
fn mixed_rates_and_xof_match_reference() {
    let mut rng = StdRng::seed_from_u64(42);
    let mut p = Program::new();
    let mut w = Witness::default();
    let mut checks: Vec<(u32, Vec<u8>)> = vec![];
    for n in [0usize, 135, 136, 1568, 300] {
        let m = random_bytes(&mut rng, n);
        let o = p.blob(n);
        w.bytes.insert(o, m.clone());
        let seg = p.whole(o);
        let d = p.hash(RATE_SHA3_256, SHA3_DOMAIN, vec![seg.clone()], 1);
        checks.push((d, Sha3_256::digest(&m).to_vec()));
        let d = p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![seg.clone()], 3);
        let mut out = vec![0u8; 3 * 136];
        let mut h = Shake256::default();
        h.update(&m);
        h.finalize_xof().read(&mut out);
        checks.push((d, out));
        let d = p.hash(RATE_SHAKE128, SHAKE_DOMAIN, vec![seg], 4);
        let mut out = vec![0u8; 4 * 168];
        let mut h = Shake128::default();
        h.update(&m);
        h.finalize_xof().read(&mut out);
        checks.push((d, out));
    }
    let n = evaluate(&p, &w);
    for (o, expected) in &checks {
        assert_eq!(&n.vals[*o as usize][..expected.len()], expected.as_slice());
    }
    assert!(accepted(&p, &n, |_| {}));
}

/// A program binding a digest to a public value; the wrong public digest is refused.
#[test]
fn digest_bound_to_public_value() {
    let mut rng = StdRng::seed_from_u64(3);
    let m = random_bytes(&mut rng, 500);
    let mut p = Program::new();
    let o = p.blob(500);
    let expected = p.public(64);
    let seg = p.whole(o);
    let d = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![seg], 1);
    p.assert_eq(d, 0, expected, 0, 64);
    let mut w = Witness::default();
    w.bytes.insert(o, m.clone());
    w.bytes.insert(expected, Sha3_512::digest(&m).to_vec());
    assert!(accepted(&p, &evaluate(&p, &w), |_| {}));
    let mut bad = Sha3_512::digest(&m).to_vec();
    bad[63] ^= 1;
    w.bytes.insert(expected, bad);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

fn small() -> (Program, payment_air::program::Native) {
    let mut rng = StdRng::seed_from_u64(99);
    let msgs: Vec<Vec<u8>> = [10usize, 100, 200, 71].iter().map(|&n| random_bytes(&mut rng, n)).collect();
    let lens: Vec<usize> = msgs.iter().map(Vec::len).collect();
    let (mut p, ins, outs) = hash_messages(RATE_SHA3_512, SHA3_DOMAIN, &lens, 1);
    // add a SHAKE256 instance with squeeze rows
    let seg = p.whole(ins[2]);
    p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![seg], 2);
    let _ = outs;
    let n = evaluate(&p, &witness(&ins, &msgs));
    (p, n)
}

#[test]
fn tampered_block_bit_rejected() {
    let (p, n) = small();
    let l = SpongeLayout { rate_lanes: 9 };
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "sponge_r9");
        let t = &mut b.traces[k].0;
        let c = 1 * l.width() + l.block_bits() + 5;
        t.values[c] = F::ONE - t.values[c];
    }));
}

#[test]
fn tampered_keccak_cell_rejected() {
    let (p, n) = small();
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "keccakf");
        let t = &mut b.traces[k].0;
        let c = 5 * t.width + 200;
        t.values[c] = F::ONE - t.values[c];
    }));
}

#[test]
fn tampered_blob_byte_rejected() {
    let (p, n) = small();
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "blob");
        let t = &mut b.traces[k].0;
        t.values[3 * 9] = F::ONE - t.values[3 * 9]; // flip bit 0 of byte 3
    }));
}

#[test]
fn wrong_padding_rejected_even_if_consistent() {
    // Keccak-256 padding (0x01) on a SHA3 message, with consistent sponge rows, Keccak trace and
    // assembler bytes: refused (assembler padding constants and sponge padding check).
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| r.is_pad).unwrap();
    let pos = rows[i].data_len;
    rows[i].block[pos] ^= 0x06 ^ 0x01;
    recompute_rows(rows, i, 9);
    let asm = &mut n.asm.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    asm[i][pos] ^= 0x06 ^ 0x01;
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn chain_break_rejected_even_if_consistent() {
    // Second block of the 100-byte message restarts from a zero state (valid permutation).
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| !r.is_first).unwrap();
    rows[i].in_state = [0; 25];
    recompute_rows(rows, i, 9);
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn truncated_squeeze_rejected() {
    // Drop the last SHAKE256 squeeze row and end the message one row early.
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 17).unwrap().1;
    let last = rows.len() - 1;
    assert!(rows[last].is_sq);
    rows.pop();
    rows[last - 1].is_end = true;
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn absorb_row_marked_squeeze_rejected() {
    // Claim the second absorb block of a message is a squeeze row (skip absorbing it).
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| !r.is_first && !r.is_sq).unwrap();
    rows[i].is_sq = true;
    rows[i].block = vec![0; 72];
    recompute_rows(rows, i, 9);
    assert!(!accepted(&p, &n, |_| {}));
}

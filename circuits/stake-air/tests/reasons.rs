//! Refusal reasons of the new AIRs (backend debugger): fully consistent witnesses that are wrong
//! only in the property a new AIR enforces must fail in that AIR, and the valid witness must
//! pass every constraint and bus. (The differential suites only compare verdicts.)

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};

use common::*;
use stake_air::attest::{build_attestation, parse_attestation_input};

fn reason(a: &Attest) -> String {
    let f = parse_attestation_input(&a.bytes()).unwrap();
    let b = build_attestation(&f, &a.ctx).expect("witness generation");
    match catch_unwind(AssertUnwindSafe(|| payment_air::debug_raw(&stake_air::engine(20), b.airs, b.traces))) {
        Ok(()) => "no failure".into(),
        Err(e) => e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|x| x.to_string())).unwrap_or_default(),
    }
}

fn set_epoch(a: &mut Attest, epoch: u64) {
    a.st.epoch = epoch;
    a.ctx.epoch = epoch;
    a.f.context.epoch = epoch;
    a.st.vote_nullifier = vote_nullifier(&a.f.k, epoch);
    a.st.equivocation_tag = equivocation_tag(&a.f.k, epoch, &a.st.checkpoint_id);
    a.resign();
}

#[test]
fn new_air_refusal_reasons() {
    let base = attest(&AttestSpec::default());
    assert_eq!(reason(&base), "no failure");

    // k = p + 3, bond bound to these bytes, tag consistent (equal mod p): only k < p fails
    let mut knc = stake_air::field::Fe::p_minus_1_bytes();
    let mut carry = 4u16;
    for i in (0..32).rev() {
        let v = knc[i] as u16 + carry;
        knc[i] = v as u8;
        carry = v >> 8;
    }
    let mut spec = AttestSpec::default();
    spec.k = knc;
    spec.bond = BondBytes::standard(&knc, 0x40);
    let r = reason(&attest(&spec));
    eprintln!("NON-CANONICAL K: {r}");
    assert!(r.contains("TagAir"), "{r}");

    let mut a = base.clone();
    a.st.equivocation_tag = equivocation_tag(&a.f.k, ATTEST_EPOCH, &[0xC1; 64]);
    a.resign();
    let r = reason(&a);
    eprintln!("TAG OF ANOTHER CHECKPOINT: {r}");
    assert!(r.contains("TagAir"), "{r}");

    let mut a = base.clone();
    set_epoch(&mut a, ACTIVATION - 1);
    let r = reason(&a);
    eprintln!("BEFORE ACTIVATION: {r}");
    assert!(r.contains("CmpAir"), "{r}");

    // (An open-ended bond, STAKE_NOTE=3, has no unlock.)
    if !open_bonds() {
        let mut a = base.clone();
        set_epoch(&mut a, UNLOCK);
        let r = reason(&a);
        eprintln!("AT UNLOCK: {r}");
        assert!(r.contains("CmpAir"), "{r}");
    }

    let mut a = base.clone();
    a.st.session_public_key = auth(0x11).public_key();
    a.resign();
    let r = reason(&a);
    eprintln!("SESSION = VOTING: {r}");
    assert!(r.contains("NeqAir"), "{r}");
}

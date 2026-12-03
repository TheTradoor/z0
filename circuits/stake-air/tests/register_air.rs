//! Finality session-key registrations (S2a): an attestation with duty `session_key_duty_id(q)`,
//! proved by the attestation program with the duty as a public input (sa2), decided
//! differentially against `check_transport_attestation_for_duty` (z0-stake at HEAD, which takes
//! the expected duty from its caller). The same pinned key proves the checkpoint duty.

mod common;

use common::*;
use stake_air::{
    attest::{build_attestation_for_duty, parse_attestation_input, AttestationVerifier},
    bench::BENCH_REGISTRATION_PERIOD,
    prove::{decode_proof, encode_proof, Keys},
};
use z0_stake::{
    check_transport_attestation_for_duty, checkpoint_duty_id, decode_transport_attestation_input, extract_equivocation_key, session_key_duty_id,
    TransportAttestationContext,
};

const Q: u64 = BENCH_REGISTRATION_PERIOD;

struct Harness {
    keys: Keys,
    v: AttestationVerifier,
    agree: usize,
    accepted: usize,
}

impl Harness {
    fn new() -> Self {
        let a = registration(Q, 0x80);
        let f = parse_attestation_input(&a.bytes()).unwrap();
        let setup = build_attestation_for_duty(&f, &a.ctx, &session_key_duty_id(Q)).expect("setup build");
        let t = std::time::Instant::now();
        let keys = Keys::new(&setup.airs);
        eprintln!("keygen {:.1} s, {} AIRs, {} main cells", t.elapsed().as_secs_f64(), setup.airs.len(), setup.cells());
        let inner = keys.shape_verifier(stake_air::engine(20), &setup.program, setup.airs.len() - setup.n_program_airs);
        Self { keys, v: AttestationVerifier { inner, ids: setup.ids.clone() }, agree: 0, accepted: 0 }
    }

    /// Oracle and circuit on the same bytes, context and expected duty.
    fn case(&mut self, label: &str, a: &Attest, duty: &[u8; 32]) -> Option<Vec<u8>> {
        let bytes = a.bytes();
        let oracle = decode_transport_attestation_input(&bytes).and_then(|i| check_transport_attestation_for_duty(&i, &a.ctx, duty));
        let mut proof = None;
        let circuit: Result<(), String> = (|| {
            let f = parse_attestation_input(&bytes).ok_or("parse")?;
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_attestation_for_duty(&f, &a.ctx, duty)))
                .map_err(|_| "witness generation panicked".to_string())??;
            let t = std::time::Instant::now();
            let p = self.keys.prove(built.traces)?;
            let pt = t.elapsed().as_secs_f64();
            let pb = encode_proof(&p);
            let t = std::time::Instant::now();
            let r = self.v.verify_for_duty(&p, &f.statement, &a.ctx, duty).map_err(|e| format!("{e:?}"));
            eprintln!("  prove {pt:.2} s, verify {:.2} s, proof {} bytes", t.elapsed().as_secs_f64(), pb.len());
            proof = Some(pb);
            r
        })();
        eprintln!("CASE {label}: oracle {:?} | circuit {:?}", oracle.as_ref().map(|_| "accept").map_err(|e| format!("{e:?}")), circuit.as_ref().map(|_| "accept"));
        assert_eq!(oracle.is_ok(), circuit.is_ok(), "{label}: oracle and circuit disagree");
        self.agree += 1;
        self.accepted += oracle.is_ok() as usize;
        if circuit.is_ok() {
            proof
        } else {
            None
        }
    }
}

/// A registration of the default bond for period `q`, with a fresh session key and throwaway
/// claim fields (`fresh`), as the staking daemon builds it.
fn registration(q: u64, fresh: u8) -> Attest {
    attest(&AttestSpec { duty: session_key_duty_id(q), fresh, ..AttestSpec::default() })
}

fn edit(base: &Attest, f: impl FnOnce(&mut Attest)) -> Attest {
    let mut a = base.clone();
    f(&mut a);
    a
}

fn set_epoch(a: &mut Attest, epoch: u64) {
    let duty = a.st.duty_id;
    a.st.epoch = epoch;
    a.ctx.epoch = epoch;
    a.f.context.epoch = epoch;
    a.st.vote_nullifier = vote_nullifier_for(&a.f.k, epoch, &duty);
    a.st.equivocation_tag = equivocation_tag_for(&a.f.k, epoch, &duty, &a.st.checkpoint_id);
}

fn refuse<E: std::fmt::Debug>(label: &str, r: Result<(), E>) {
    eprintln!("CASE {label}: oracle n/a | verifier {:?}", r.as_ref().map(|_| "accept"));
    assert!(r.is_err(), "{label} must be refused");
}

#[test]
fn registration_differential() {
    let mut h = Harness::new();
    let dq = session_key_duty_id(Q);
    let dq1 = session_key_duty_id(Q + 1);
    let base = registration(Q, 0x80);

    // ---- accepted: both duties under one key ----
    let ok = h.case("registration, period q", &base, &dq).expect("valid registration");
    let next = registration(Q + 1, 0x90);
    h.case("registration, period q + 1 (other session key and claim fields)", &next, &dq1);
    let cp = attest(&AttestSpec::default());
    let cp_ok = h.case("checkpoint attestation under the same key", &cp, &checkpoint_duty_id()).expect("valid checkpoint");
    let second = edit(&base, |a| {
        a.st.checkpoint_id = [0xC1; 64];
        a.ctx.checkpoint_id = [0xC1; 64];
        a.f.context.checkpoint_id = [0xC1; 64];
        a.st.equivocation_tag = equivocation_tag_for(&a.f.k, ATTEST_EPOCH, &dq, &[0xC1; 64]);
        a.resign()
    });
    h.case("registration, period q, another checkpoint (kind 4 evidence half)", &second, &dq);
    // two registrations of one bond and period for different checkpoints reveal k
    let ev = extract_equivocation_key(&base.st, &second.st).expect("registration equivocation extracts k");
    assert_eq!(ev.stake_secret().export_backup().as_ref(), &base.f.k);

    // ---- wrong duty (consistent statements, re-signed) ----
    h.case("wrong duty: statement for q + 1, ledger expects q", &next, &dq);
    h.case("wrong duty: checkpoint statement, ledger expects registration q", &cp, &dq);
    h.case("wrong duty: registration q, ledger expects the checkpoint duty", &base, &checkpoint_duty_id());
    h.case("wrong duty: registration q, ledger expects q - 1", &base, &session_key_duty_id(Q - 1));

    // ---- witness/statement mutations of a registration ----
    h.case("vote nullifier of the checkpoint duty (re-signed)", &edit(&base, |a| {
        a.st.vote_nullifier = vote_nullifier(&a.f.k, ATTEST_EPOCH);
        a.resign()
    }), &dq);
    h.case("vote nullifier of period q + 1 (re-signed)", &edit(&base, |a| {
        a.st.vote_nullifier = vote_nullifier_for(&a.f.k, ATTEST_EPOCH, &dq1);
        a.resign()
    }), &dq);
    h.case("equivocation tag of period q + 1 (re-signed)", &edit(&base, |a| {
        a.st.equivocation_tag = equivocation_tag_for(&a.f.k, ATTEST_EPOCH, &dq1, &a.st.checkpoint_id);
        a.resign()
    }), &dq);
    h.case("registration before activation (consistent)", &edit(&base, |a| {
        set_epoch(a, ACTIVATION - 1);
        a.resign()
    }), &dq);
    // An open-ended bond (stake statement v3) has no unlock: accepted then.
    h.case(if open_bonds() { "registration at epoch 52 (open-ended bond)" } else { "registration at unlock (consistent)" }, &edit(&base, |a| {
        set_epoch(a, UNLOCK);
        a.resign()
    }), &dq);
    h.case("signature byte", &edit(&base, |a| a.f.sig[1000] ^= 1), &dq);
    h.case("session key = voting key (re-signed)", &edit(&base, |a| {
        a.st.session_public_key = auth(a.signer).public_key();
        a.resign()
    }), &dq);

    // ---- verifier-only: a valid proof under another expected duty or statement ----
    let mut p2 = 0;
    let proof = decode_proof(&ok).unwrap();
    refuse("registration proof as the checkpoint duty", h.v.verify(&proof, &base.f.statement, &base.ctx));
    refuse("registration proof for q as q + 1", h.v.verify_for_duty(&proof, &base.f.statement, &base.ctx, &dq1));
    refuse("registration proof with the q + 1 statement", h.v.verify_for_duty(&proof, &next.f.statement, &next.ctx, &dq1));
    let cpp = decode_proof(&cp_ok).unwrap();
    refuse("checkpoint proof as registration q", h.v.verify_for_duty(&cpp, &cp.f.statement, &cp.ctx, &dq));
    p2 += 4;
    let mut ctx = base.ctx.clone();
    ctx.epoch += 1;
    refuse("context epoch + 1", h.v.verify_for_duty(&proof, &base.f.statement, &ctx, &dq));
    p2 += 1;

    eprintln!("SUMMARY registration: {} differential cases agree ({} accepted), {} verifier-only refusals", h.agree, h.accepted, p2);
    assert_eq!(h.accepted, if open_bonds() { 5 } else { 4 });
    let _ = TransportAttestationContext::clone;
}

#[test]
fn write_registration_fixture() {
    let dir = if open_bonds() { "bench/fixtures/note3" } else { "bench/fixtures" };
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(format!("{dir}/register.bin"), registration(Q, 0x80).bytes()).unwrap();
}

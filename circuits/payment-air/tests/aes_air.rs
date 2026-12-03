//! AES-256-GCM AIRs: accept the aes-gcm 0.11.1 ciphertext || tag; refuse a wrong public
//! ciphertext or tag, another key and another plaintext.

use std::panic::{catch_unwind, AssertUnwindSafe};

use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use payment_air::{aes_air::build_gcm_check, engine, prove_raw};
use rand::{rngs::StdRng, Rng, SeedableRng};

type Case = ([u8; 32], [u8; 12], Vec<u8>, Vec<u8>, Vec<u8>);

fn case(seed: u64, aad_len: usize, pt_len: usize) -> Case {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    rng.fill(&mut key);
    rng.fill(&mut nonce);
    let aad: Vec<u8> = (0..aad_len).map(|_| rng.random()).collect();
    let pt: Vec<u8> = (0..pt_len).map(|_| rng.random()).collect();
    let mut full = b"hdr".to_vec();
    full.extend_from_slice(&aad);
    let mut buf = pt.clone();
    Aes256Gcm::new_from_slice(&key).unwrap().encrypt_in_place(&Nonce::from(nonce), &full, &mut buf).unwrap();
    (key, nonce, aad, pt, buf)
}

fn accepted(cases: &[Case]) -> bool {
    let (airs, traces) = build_gcm_check(cases);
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

#[test]
fn two_envelopes_prove() {
    // the payment shape: ~1.8 KB AAD, 410-byte note opening
    assert!(accepted(&[case(1, 1786, 418), case(2, 1786, 418)]));
}

#[test]
fn wrong_ciphertext_rejected() {
    let mut c = case(3, 100, 418);
    c.4[200] ^= 1;
    assert!(!accepted(&[c]));
}

#[test]
fn wrong_tag_rejected() {
    let mut c = case(4, 100, 418);
    let n = c.4.len();
    c.4[n - 1] ^= 0x80;
    assert!(!accepted(&[c]));
}

#[test]
fn other_key_rejected() {
    let mut c = case(5, 100, 418);
    c.0[0] ^= 1; // consistent encryption under another key, public ciphertext unchanged
    assert!(!accepted(&[c]));
}

#[test]
fn other_plaintext_rejected() {
    let mut c = case(6, 100, 418);
    c.3[417] ^= 1;
    assert!(!accepted(&[c]));
}

#[test]
#[ignore]
fn debug_refusal_reasons() {
    let run = |label: &str, c: Case| {
        let (airs, traces) = build_gcm_check(&[c]);
        let r = catch_unwind(AssertUnwindSafe(|| payment_air::debug_raw(&engine(20), airs, traces)));
        eprintln!("CASE {label}: {}", if r.is_ok() { "no failure" } else { "refused" });
    };
    let mut c = case(3, 100, 418);
    c.4[200] ^= 1;
    run("WRONG_CT", c);
    let mut c = case(4, 100, 418);
    let n = c.4.len();
    c.4[n - 1] ^= 0x80;
    run("WRONG_TAG", c);
    let mut c = case(5, 100, 418);
    c.0[0] ^= 1;
    run("OTHER_KEY", c);
    let mut c = case(6, 100, 418);
    c.3[417] ^= 1;
    run("OTHER_PT", c);
}

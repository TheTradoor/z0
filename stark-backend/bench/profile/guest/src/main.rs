//! Cycle profile of the z0 relation's primitives on the OpenVM rv32im guest (execution only).
//! Input: mode u8 | reps u32 LE | payload. Modes:
//!   0 baseline (decode only), 1 ML-DSA-87 verify_authorization, 2 ML-KEM-1024 + SHA3-512 KDF +
//!   AES-256-GCM envelope check (verify_encryption_witness), 3 SHA3-512 of 418 bytes.
//! Every check must succeed, else the guest panics (so a wrong fixture cannot look cheap).
openvm::entry!(main);

use sha3::{Digest, Sha3_512};
use z0_crypto::{
    verify_authorization, verify_encryption_witness, Context, EncryptionWitness, SealedNote,
};
use zeroize::Zeroizing;

struct R<'a>(&'a [u8]);
impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    fn var(&mut self) -> &'a [u8] {
        let n = self.u32() as usize;
        self.take(n)
    }
    fn ctx(&mut self) -> Context {
        Context {
            chain_id: self.take(32).try_into().unwrap(),
            protocol_version: self.u32(),
            output_tag: self.take(32).try_into().unwrap(),
        }
    }
}

pub fn main() {
    let input = openvm::io::read_vec();
    let mode = input[0];
    let mut r = R(&input[1..]);
    let reps = r.u32();
    let mut acc = 0u32;
    match mode {
        0 => {}
        1 => {
            let pk = r.var();
            let ctx = r.ctx();
            let msg = r.var();
            let sig = r.var();
            for _ in 0..reps {
                verify_authorization(pk, &ctx, msg, sig).expect("signature");
                acc += 1;
            }
        }
        2 => {
            let rk = r.var();
            let ctx = r.ctx();
            let pt = r.var();
            let rnd: [u8; 32] = r.take(32).try_into().unwrap();
            let sealed = SealedNote::from_bytes(r.var()).expect("sealed");
            let w = EncryptionWitness::from_private_prover_randomness(&Zeroizing::new(rnd));
            for _ in 0..reps {
                verify_encryption_witness(rk, &ctx, pt, &w, &sealed).expect("envelope");
                acc += 1;
            }
        }
        3 => {
            let data = r.var();
            let mut d = [0u8; 64];
            for _ in 0..reps {
                let mut h = Sha3_512::new();
                h.update(data);
                h.update(d);
                d.copy_from_slice(&h.finalize());
            }
            acc = d[0] as u32;
        }
        _ => panic!("mode"),
    }
    openvm::io::reveal_u32(acc, 0);
}

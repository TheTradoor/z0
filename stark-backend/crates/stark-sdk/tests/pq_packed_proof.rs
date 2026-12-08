//! z0 fork: the packed proof encoding (31 bits per field element), feature `packed-proof`.
//!   cargo test --release -p openvm-stark-sdk --features zk,shared-preprocessed,compact-proof,packed-proof --test pq_packed_proof
#![cfg(feature = "packed-proof")]

use std::io::Cursor;

use openvm_stark_backend::{
    codec::{decode_packed31, encode_packed31, Decode, Encode, WIRE_FLAG_PACKED31},
    p3_field::PrimeField32,
    proof::{Proof, PROOF_WIRE_VERSION},
    test_utils::{FibFixture, InteractionsFixture11, TestFixture},
    StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params_fold2, Pq128InnerConfig, PqRefEngine, F};

type SC = Pq128InnerConfig;

const P: u32 = F::ORDER_U32;

fn packed(vals: &[u32]) -> Vec<u8> {
    let mut out = vec![];
    encode_packed31(vals.iter().copied(), &mut out).unwrap();
    out
}

#[test]
fn packed_values_round_trip_at_every_length() {
    let mut x = 0x1234_5678u32;
    for n in 0..70usize {
        let vals: Vec<u32> = (0..n)
            .map(|i| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                match i % 5 {
                    0 => 0,
                    1 => P - 1,
                    _ => x % P,
                }
            })
            .collect();
        let bytes = packed(&vals);
        assert_eq!(bytes.len(), (31 * n).div_ceil(8));
        let mut r = Cursor::new(&bytes[..]);
        assert_eq!(decode_packed31(&mut r, n, P).unwrap(), vals);
        assert_eq!(r.position() as usize, bytes.len());
    }
}

#[test]
fn packed_values_have_one_encoding() {
    // a value of p or more
    for v in [P, P + 1, (1 << 31) - 1] {
        let bytes = packed(&[5, v, 7]);
        assert!(decode_packed31(&mut Cursor::new(&bytes[..]), 3, P).is_err(), "{v}");
    }
    // every pad bit
    for n in 1..9usize {
        let vals = vec![P - 1; n];
        let bytes = packed(&vals);
        let pad = bytes.len() * 8 - 31 * n;
        for bit in 0..pad {
            let mut b = bytes.clone();
            *b.last_mut().unwrap() |= 0x80 >> bit;
            assert!(decode_packed31(&mut Cursor::new(&b[..]), n, P).is_err(), "n {n} pad bit {bit}");
        }
        assert!(decode_packed31(&mut Cursor::new(&bytes[..bytes.len() - 1]), n, P).is_err());
    }
}

#[test]
fn packed_proofs_decode_to_the_same_proof_and_changed_bytes_fail() {
    let engine = PqRefEngine::<SC>::new(pq_app_params_fold2(14).unwrap());
    for (vk, proof) in [
        FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine),
        InteractionsFixture11.keygen_and_prove(&engine),
    ] {
        let bytes = proof.encode_to_vec().unwrap();
        assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), PROOF_WIRE_VERSION | WIRE_FLAG_PACKED31);
        let decoded = Proof::<SC>::decode_from_bytes(&bytes).expect("decodes");
        engine.verify(&vk, &decoded).expect("decoded proof verifies");
        assert_eq!(decoded.encode_to_vec().unwrap(), bytes);

        let w = &proof.whir_proof;
        let elems = w.initial_round_opened_rows.iter().flatten().flatten().map(Vec::len).sum::<usize>()
            + 10 * w.codeword_opened_values.iter().flatten().map(Vec::len).sum::<usize>();
        eprintln!("packed toy proof: {} bytes, {} opened field elements", bytes.len(), elems);

        // the unpacked layout is refused by its version word
        let mut plain = bytes.clone();
        plain[..4].copy_from_slice(&PROOF_WIRE_VERSION.to_le_bytes());
        assert!(Proof::<SC>::decode_from_bytes(&plain).is_err());

        // a flipped bit either fails to decode or fails to verify
        let mut refused = 0;
        for i in 0..200 {
            let mut b = bytes.clone();
            let at = 4 + i * (b.len() - 5) / 199;
            b[at] ^= 1 << (i % 8);
            match Proof::<SC>::decode_from_bytes(&b) {
                Ok(p) => assert!(engine.verify(&vk, &p).is_err(), "flipped bit at byte {at}"),
                Err(_) => refused += 1,
            }
        }
        eprintln!("  {refused} of 200 flipped bits refused by the decoder, the rest by the verifier");
        assert!(Proof::<SC>::decode_from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Proof::<SC>::decode_from_bytes(&longer).is_err());
    }
}

//! d2 key binding: the native verification against committed (A^, NTT(t1*2^d), tr) must accept and
//! refuse exactly as `z0_crypto::verify_authorization` (ml-dsa 0.1.1) does, and the binding
//! hash proves through the AIR bus layer.

mod common;

use common::accepted;
use payment_air::{
    mldsa::{verify_d2, D2Key, D2_BINDING_DOMAIN, PK_BYTES, Q},
    program::{evaluate, Program, Seg, Witness},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_crypto::{verify_authorization, AuthorizationKey, Context};

// Private constants of z0-crypto, copied (the test fails if they drift: verification would
// disagree with verify_authorization).
const SIGNATURE_CONTEXT: &[u8] = b"z0 authorization v2";
const AUTHORIZATION_DOMAIN: &[u8] = b"z0.crypto.authorization.v1";
const SUITE_VERSION: u16 = 1;

fn frame(out: &mut Vec<u8>, f: &[u8]) {
    out.extend_from_slice(&(f.len() as u32).to_be_bytes());
    out.extend_from_slice(f);
}

fn authorization_bytes(ctx: &Context, msg: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    frame(&mut b, AUTHORIZATION_DOMAIN);
    frame(&mut b, &SUITE_VERSION.to_be_bytes());
    frame(&mut b, &ctx.encode());
    frame(&mut b, msg);
    b
}

fn both(pk: &[u8], d2: &D2Key, ctx: &Context, msg: &[u8], sig: &[u8]) -> (bool, bool) {
    let oracle = verify_authorization(pk, ctx, msg, sig).is_ok();
    let ours = verify_d2(d2, SIGNATURE_CONTEXT, &authorization_bytes(ctx, msg), sig);
    (oracle, ours)
}

#[test]
fn d2_verification_matches_ml_dsa() {
    let mut rng = StdRng::seed_from_u64(204);
    for k in 0..3 {
        let key = AuthorizationKey::generate().unwrap();
        let pk = key.public_key();
        assert_eq!(pk.len(), PK_BYTES);
        let d2 = D2Key::from_pk(&pk);
        assert!(d2.a_hat.iter().flatten().flatten().all(|&c| c < Q));
        for m in 0..4 {
            let mut ctx = Context { chain_id: [0; 32], protocol_version: 3, output_tag: [0; 32] };
            rng.fill(&mut ctx.chain_id);
            rng.fill(&mut ctx.output_tag);
            let msg: Vec<u8> = (0..64).map(|_| rng.random()).collect();
            let sig = key.sign(&ctx, &msg).unwrap();
            assert_eq!(both(&pk, &d2, &ctx, &msg, &sig), (true, true), "key {k} msg {m}");

            // refusals: every one must agree with the oracle
            let mut other = msg.clone();
            other[0] ^= 1;
            assert_eq!(both(&pk, &d2, &ctx, &other, &sig), (false, false));
            let mut ctx2 = Context { protocol_version: 4, ..ctx };
            ctx2.output_tag = ctx.output_tag;
            assert_eq!(both(&pk, &d2, &ctx2, &msg, &sig), (false, false));
            for pos in [0usize, 63, 64, 100, 2000, 4543, 4544 + 10, 4544 + 74, 4544 + 75, 4626] {
                let mut s = sig.clone();
                s[pos] ^= 0x01;
                let (o, d) = both(&pk, &d2, &ctx, &msg, &s);
                assert_eq!(o, d, "tampered byte {pos}: oracle {o} d2 {d}");
            }
        }
    }
}

#[test]
fn d2_refuses_wrong_committed_values() {
    let key = AuthorizationKey::generate().unwrap();
    let pk = key.public_key();
    let ctx = Context { chain_id: [9; 32], protocol_version: 1, output_tag: [4; 32] };
    let sig = key.sign(&ctx, b"payment").unwrap();
    let m = authorization_bytes(&ctx, b"payment");
    let good = D2Key::from_pk(&pk);
    assert!(verify_d2(&good, SIGNATURE_CONTEXT, &m, &sig));
    let mut bad = good.clone();
    bad.a_hat[3][2][77] = (bad.a_hat[3][2][77] + 1) % Q;
    assert!(!verify_d2(&bad, SIGNATURE_CONTEXT, &m, &sig));
    let mut bad = good.clone();
    bad.t1_2d_hat[5][0] = (bad.t1_2d_hat[5][0] + 1) % Q;
    assert!(!verify_d2(&bad, SIGNATURE_CONTEXT, &m, &sig));
    let mut bad = good.clone();
    bad.tr[0] ^= 1;
    assert!(!verify_d2(&bad, SIGNATURE_CONTEXT, &m, &sig));
    // and the binding separates them
    let mut bad = good.clone();
    bad.a_hat[0][0][0] = (bad.a_hat[0][0][0] + 1) % Q;
    assert_ne!(good.binding(), bad.binding());
    let other = D2Key::from_pk(&AuthorizationKey::generate().unwrap().public_key());
    assert_ne!(good.binding(), other.binding());
}

/// The d2 binding hash `hash_fields(domain, [tr, C_A, C_T])` through the AIR byte layer, bound to
/// a public value (in the payment it is compared with the note's owner binding instead).
#[test]
fn d2_binding_proves_in_air() {
    let key = AuthorizationKey::generate().unwrap();
    let d2 = D2Key::from_pk(&key.public_key());
    let mut p = Program::new();
    let tr = p.blob(64);
    let ca = p.blob(64);
    let ct = p.blob(64);
    let expected = p.public(64);
    let segs = p.framed(D2_BINDING_DOMAIN, &[p.whole(tr), p.whole(ca), p.whole(ct)]);
    let d = p.hash(RATE_SHA3_512, SHA3_DOMAIN, segs, 1);
    p.assert_eq(d, 0, expected, 0, 64);
    assert_eq!(p.hashes[0].absorb_blocks(), 4, "d2 binding costs 4 Keccak-f permutations");
    let mut w = Witness::default();
    w.bytes.insert(tr, d2.tr.to_vec());
    w.bytes.insert(ca, d2.commit_a().to_vec());
    w.bytes.insert(ct, d2.commit_t().to_vec());
    w.bytes.insert(expected, d2.binding().to_vec());
    let n = evaluate(&p, &w);
    assert_eq!(&n.vals[d as usize][..64], &d2.binding()[..]);
    assert!(accepted(&p, &n, |_| {}));
    let _ = Seg::Const(vec![]);
}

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

/// The ML-DSA-87 key of a z0 recovery phrase: SHAKE256 over the framed domain, label and
/// entropy (z0-wallet src/recovery.rs).
fn phrase_key(entropy: [u8; 32]) -> AuthorizationKey {
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    let mut h = Shake256::default();
    for f in [b"z0.wallet.recovery-phrase.v1".as_slice(), b"ml-dsa-87", &entropy] {
        h.update(&(f.len() as u32).to_be_bytes());
        h.update(f);
    }
    let mut seed = [0u8; 32];
    h.finalize_xof().read(&mut seed);
    AuthorizationKey::from_backup_seed(seed.into()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every main address carries the d2 binding of its owner key, so the binding is frozen:
/// pinned for the keys of two phrases (z0-wallet testdata/address-golden.json). A change to
/// the Poseidon2 constants, the tags or the domain fails here.
#[test]
fn d2_binding_is_pinned() {
    use sha3::{Digest, Sha3_256};
    const ZERO_PK: &str = "a66720500b0fbccb1078b8c446b7dc97ea08de656b1dde24a668b1cba37afc62";
    const ZERO_D2: &str = "576e9fcc03f9864aa870fece61310c6079c98a0de077769fa4cd8dabe0b1c1cab1688ce31ad310b87068d197992e22cdb57454eee3a7ca48c2d29449a2d99005";
    const X42_PK: &str = "b222d2a4b3cabbd77017f7727f325ab5e14b5b78dcc0251a0a1eae542735bd8c";
    const X42_D2: &str = "50be6010916b0fef5a58698a2df624297e8df75570b49236993d592d2f33ea77a9af2cd32ee74eadb607f08d72ceeebbd8c754815373670dcf471438a6efdeff";
    let pinned = [([0u8; 32], ZERO_PK, ZERO_D2), ([0x42u8; 32], X42_PK, X42_D2)];
    for (entropy, pk_hash, binding) in pinned {
        let pk = phrase_key(entropy).public_key();
        assert_eq!(hex(&Sha3_256::digest(&pk)), pk_hash);
        assert_eq!(hex(&D2Key::from_pk(&pk).binding()), binding);
        assert_eq!(hex(&payment_air::prover::owner_binding(payment_air::payment::KeyMode::D2, &pk).unwrap()), binding);
    }
}

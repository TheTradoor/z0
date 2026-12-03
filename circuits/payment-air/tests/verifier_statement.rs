//! The verifier rebuilds the public values from the expected statement.
//! A valid proof for statement A is refused when checked against statement B.

use payment_air::{
    engine,
    program::{build, evaluate},
    programs::{membership, membership_witness, origin, origin_witness},
    prove_raw,
    verifier::{ExpectedStatement, ShapeVerifier, VerifyError},
};
use rand::{rngs::StdRng, Rng, SeedableRng};

fn r64(rng: &mut StdRng) -> [u8; 64] {
    let mut a = [0u8; 64];
    rng.fill(&mut a[..]);
    a
}

#[test]
fn membership_proof_bound_to_its_statement() {
    let mut rng = StdRng::seed_from_u64(1);
    let (p, ids) = membership(32);
    let chain = [5u8; 32];
    let leaf = r64(&mut rng);
    let sibs: Vec<[u8; 64]> = (0..32).map(|_| r64(&mut rng)).collect();
    let w0 = membership_witness(&ids, chain, leaf, 77, &sibs, [0; 64]);
    let anchor_a: [u8; 64] = evaluate(&p, &w0).vals[ids.root as usize][..64].try_into().unwrap();
    let w = membership_witness(&ids, chain, leaf, 77, &sibs, anchor_a);
    let b = build(&p, &evaluate(&p, &w));
    let proof = prove_raw(&engine(20), b.airs, b.traces).expect("honest proof");

    let v = ShapeVerifier::new(engine(20), p.clone(), vec![]);
    let st = |chain: [u8; 32], anchor: [u8; 64]| {
        let mut s = ExpectedStatement::default();
        s.public.insert(ids.chain, chain.to_vec());
        s.public.insert(ids.anchor, anchor.to_vec());
        s
    };
    assert!(v.verify(&proof, &st(chain, anchor_a)).is_ok(), "statement A");

    // statement B: another anchor, or another chain id
    let mut anchor_b = anchor_a;
    anchor_b[0] ^= 1;
    assert!(matches!(v.verify(&proof, &st(chain, anchor_b)), Err(VerifyError::PublicValuesMismatch { .. })));
    assert!(matches!(v.verify(&proof, &st([6u8; 32], anchor_a)), Err(VerifyError::PublicValuesMismatch { .. })));

    // relabelling the proof with statement B's public values breaks the proof itself
    let mut relabelled = proof.clone();
    let expected_b =
        payment_air::verifier::expected_public_values(&v.program, &v.names, 0, &st(chain, anchor_b)).unwrap();
    relabelled.public_values = expected_b;
    assert!(matches!(v.verify(&relabelled, &st(chain, anchor_b)), Err(VerifyError::Proof(_))));

    // malformed statement
    let mut short = st(chain, anchor_a);
    short.public.insert(ids.anchor, vec![0; 63]);
    assert!(matches!(v.verify(&proof, &short), Err(VerifyError::Statement(_))));
}

#[test]
fn origin_proof_bound_to_count() {
    let mut rng = StdRng::seed_from_u64(2);
    let (p, ids) = origin(32);
    let chain = [9u8; 32];
    let record = [4u8; payment_air::programs::ORIGIN_RECORD_BYTES];
    let sibs: Vec<[u8; 64]> = (0..32).map(|_| r64(&mut rng)).collect();
    let w0 = origin_witness(&ids, chain, &record, 1000, 5000, &sibs, [0; 64]);
    let root: [u8; 64] = evaluate(&p, &w0).vals[ids.root as usize][..64].try_into().unwrap();
    let w = origin_witness(&ids, chain, &record, 1000, 5000, &sibs, root);
    let b = build(&p, &evaluate(&p, &w));
    let proof = prove_raw(&engine(20), b.airs, b.traces).expect("honest proof");
    let v = ShapeVerifier::new(engine(20), p.clone(), vec![]);
    let st = |count: u64| {
        let mut s = ExpectedStatement::default();
        s.public.insert(ids.chain, chain.to_vec());
        s.public.insert(ids.root_pub, root.to_vec());
        s.count = Some(count);
        s
    };
    assert!(v.verify(&proof, &st(5000)).is_ok());
    // the same proof claimed for a snapshot with another count is refused
    assert!(matches!(v.verify(&proof, &st(5001)), Err(VerifyError::PublicValuesMismatch { .. })));
    assert!(matches!(v.verify(&proof, &st(1 << 33)), Err(VerifyError::Statement(_))));
}

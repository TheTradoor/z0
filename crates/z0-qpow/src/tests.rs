use super::*;
use primitive_types::U512;

fn bytes(seed: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).rotate_left(3)).collect()
}

const QUANTUS_VECTORS: &str = include_str!("../testdata/quantus-vectors.txt");

fn vectors(kind: &str) -> Vec<Vec<String>> {
    QUANTUS_VECTORS
        .lines()
        .filter(|l| l.starts_with(kind))
        .map(|l| l.split_whitespace().skip(1).map(str::to_string).collect())
        .collect()
}

#[test]
fn hash_matches_upstream_qpow_math_exactly() {
    let v = vectors("hash ");
    assert_eq!(v.len(), 64);
    for row in v {
        let seed: u8 = row[0].parse().unwrap();
        let pre: [u8; 32] = bytes(seed, 32).try_into().unwrap();
        let nonce: [u8; 64] = bytes(seed ^ 0x5a, 64).try_into().unwrap();
        assert_eq!(hex::encode(nonce_hash(&pre, &nonce)), row[1], "seed {seed}");
    }
}

#[test]
fn mined_seal_is_also_quantus_valid_at_equivalent_difficulty() {
    let commitment = [0xC3; 32];
    let header = test_header(0x11, [0x77; 32]);
    let pre = header.pre_hash();
    let mut target = [0xff; 32];
    target[0] = 0x0f; // 1 in 16
    let seal = mine(header, commitment, &target, 10_000).expect("found");
    assert_eq!(seal.check(&commitment, &target), Ok(()));
    // Same work under Quantus' rule with difficulty 8 (target MAX/8 > z0 target region).
    let v = vectors("seal ");
    assert_eq!((hex::encode(seal.nonce).as_str(), v[0][1].as_str()), (v[0][0].as_str(), "true"));
    assert!(crate::relay::meets_difficulty(&pre, &seal.nonce, U512::from(8u32)));
    assert_eq!(QuantusSeal::from_bytes(&seal.to_bytes()), Some(seal));
}

#[test]
fn binding_and_target_are_enforced() {
    let commitment = [0xC3; 32];
    let mut target = [0xff; 32];
    target[0] = 0x0f;
    let seal = mine(test_header(0x22, [0x77; 32]), commitment, &target, 10_000).unwrap();
    // Another child header (commitment) is not covered.
    assert_eq!(seal.check(&[0xC4; 32], &target), Err(SealError::CommitmentMismatch));
    let v = seal.z0_value(&commitment).unwrap();
    let mut harder = v;
    // Target just below the achieved value fails; at the value it passes.
    assert_eq!(seal.check(&commitment, &v), Ok(()));
    let mut i = 31;
    loop {
        if harder[i] > 0 { harder[i] -= 1; break; }
        harder[i] = 0xff;
        i -= 1;
    }
    assert_eq!(seal.check(&commitment, &harder), Err(SealError::InsufficientWork));
    let zero = QuantusSeal { header: test_header(0, [0; 32]), nonce: [0; 64] };
    assert_eq!(zero.check(&[0; 32], &[0xff; 32]), Err(SealError::ZeroNonce));
}

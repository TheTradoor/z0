//! z0 fork, M5: the compact (de-duplicated Merkle path) proof encoding, feature `compact-proof`.
#![cfg(feature = "compact-proof")]

use itertools::Itertools;
use openvm_stark_backend::{
    codec::{Decode, Encode},
    compact_paths::{decode_paths, encode_paths},
    proof::{MerkleProof, Proof, PROOF_WIRE_VERSION},
    test_utils::{
        test_system_params_small, FibFixture, InteractionsFixture11, MixtureFixture,
        MixtureFixtureEnum, PreprocessedAndCachedFixture, TestFixture,
    },
    StarkEngine, SystemParams,
};
use openvm_stark_sdk::config::baby_bear_poseidon2::*;
use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;

type SC = BabyBearPoseidon2Config;

const DIGEST_BYTES: usize = 4 * DIGEST_SIZE;

/// Encoded bytes of the WHIR Merkle paths in the plain encoding vs the compact one.
fn path_bytes(proof: &Proof<SC>) -> (usize, usize) {
    let w = &proof.whir_proof;
    let mut plain = 0;
    let mut compact = 0;
    let trees = w
        .initial_round_merkle_proofs
        .iter()
        .chain(w.codeword_merkle_proofs.iter());
    for paths in trees {
        if paths.is_empty() {
            continue;
        }
        let depth = paths[0].len();
        plain += paths.len() * depth * DIGEST_BYTES;
        let mut v = Vec::new();
        encode_paths::<SC, _>(paths, depth, &mut v).unwrap();
        compact += v.len();
        assert_eq!(decode_paths::<SC, _>(&mut v.as_slice(), paths.len(), depth).unwrap(), *paths);
    }
    (plain, compact)
}

fn roundtrip<Fx: TestFixture<SC>>(fx: Fx, params: SystemParams) -> (usize, usize) {
    let engine: BabyBearPoseidon2RefEngine = BabyBearPoseidon2RefEngine::new(params);
    let pk = fx.keygen(&engine).0;
    let proof = fx.prove(&engine, &pk);
    let vk = pk.get_vk();
    engine.verify(&vk, &proof).expect("proof verifies");

    let bytes = proof.encode_to_vec().unwrap();
    assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), PROOF_WIRE_VERSION);
    assert_eq!(PROOF_WIRE_VERSION & 0x0100_0000, 0x0100_0000);
    assert_eq!(Proof::<SC>::decode_from_bytes(&bytes).unwrap(), proof);
    let by_vk = Proof::<SC>::decode_from_bytes_using_vk(&vk.inner, &bytes).unwrap();
    openvm_stark_backend::verifier::proof_shape::verify_proof_shape(&vk.inner, &by_vk).unwrap();
    assert_eq!(by_vk, proof);
    engine.verify(&vk, &by_vk).expect("decoded proof verifies");

    // Every strict prefix is refused (no silent truncation).
    for cut in [bytes.len() - 1, bytes.len() / 2, 5] {
        assert!(Proof::<SC>::decode_from_bytes(&bytes[..cut]).is_err());
    }
    path_bytes(&proof)
}

#[test]
fn compact_roundtrip_and_savings() {
    let mut total = (0, 0);
    let mut add = |(p, c): (usize, usize)| {
        assert!(c < p, "compact paths {c} not smaller than plain {p}");
        total.0 += p;
        total.1 += c;
    };
    add(roundtrip(FibFixture::new(0, 1, 1 << 5), SystemParams::new_for_testing(5)));
    add(roundtrip(InteractionsFixture11, test_system_params_small(2, 5, 3)));
    let sels = (0..32).map(|i| i % 2 == 0).collect_vec();
    let params = SystemParams::new_for_testing(5);
    for parts in [1, 2] {
        let config = BabyBearPoseidon2Config::default_from_params(params.clone());
        add(roundtrip(
            PreprocessedAndCachedFixture::new(sels.clone(), config, parts),
            params.clone(),
        ));
    }
    add(roundtrip(
        MixtureFixture::<SC>::new(vec![
            MixtureFixtureEnum::FibFixture(FibFixture::new(0, 1, 8)),
            MixtureFixtureEnum::FibFixture(FibFixture::new(0, 1, 64)),
            MixtureFixtureEnum::InteractionsFixture11(InteractionsFixture11),
        ]),
        SystemParams::new_for_testing(6),
    ));
    eprintln!(
        "compact Merkle paths: {} -> {} bytes ({:.1}%)",
        total.0,
        total.1,
        100.0 * total.1 as f64 / total.0 as f64
    );
}

fn digest(x: u32) -> Digest {
    core::array::from_fn(|i| BabyBear::from_u32(x * 31 + i as u32))
}

/// Three paths of depth 2: level 0 all distinct, level 1 shared by paths 0 and 2.
fn sample() -> Vec<MerkleProof<Digest>> {
    vec![
        vec![digest(1), digest(10)],
        vec![digest(2), digest(11)],
        vec![digest(3), digest(10)],
    ]
}

/// Byte layout of `sample()`: per level `count (usize, 4 bytes)`, the digests, one-byte indices.
fn sample_bytes() -> Vec<u8> {
    let mut v = Vec::new();
    encode_paths::<SC, _>(&sample(), 2, &mut v).unwrap();
    v
}

#[test]
fn compact_paths_layout_and_canonicity() {
    let v = sample_bytes();
    let lvl0 = 4 + 3 * DIGEST_BYTES + 3;
    let lvl1 = 4 + 2 * DIGEST_BYTES + 3;
    assert_eq!(v.len(), lvl0 + lvl1);
    assert_eq!(&v[lvl0 - 3..lvl0], &[0, 1, 2]);
    assert_eq!(&v[lvl0 + lvl1 - 3..], &[0, 1, 0]);
    assert_eq!(decode_paths::<SC, _>(&mut v.as_slice(), 3, 2).unwrap(), sample());

    let refuse = |bytes: &[u8], why: &str| {
        assert!(
            decode_paths::<SC, _>(&mut &bytes[..], 3, 2).is_err(),
            "accepted: {why}"
        );
    };
    // Index out of first-appearance order (level 1: [1, 0, 0] instead of [0, 1, 0]).
    let mut b = v.clone();
    b[lvl0 + lvl1 - 3] = 1;
    b[lvl0 + lvl1 - 2] = 0;
    refuse(&b, "out-of-order indices");
    // An unused digest (level 1 indices all 0).
    let mut b = v.clone();
    b[lvl0 + lvl1 - 2] = 0;
    refuse(&b, "unused digest");
    // Index beyond the digest list.
    let mut b = v.clone();
    b[lvl0 + lvl1 - 1] = 2;
    refuse(&b, "index out of range");
    // A repeated digest (level 1 lists digest(10) twice).
    let mut b = v.clone();
    let d0 = lvl0 + 4;
    let (head, tail) = b.split_at_mut(d0 + DIGEST_BYTES);
    tail[..DIGEST_BYTES].copy_from_slice(&head[d0..]);
    refuse(&b, "repeated digest");
    // Count zero, and count above the number of paths.
    for count in [0u32, 4] {
        let mut b = v.clone();
        b[lvl0..lvl0 + 4].copy_from_slice(&count.to_le_bytes());
        refuse(&b, "digest count out of range");
    }
    // Truncation.
    refuse(&v[..v.len() - 1], "truncated");
    // Paths of different depth are refused by the encoder.
    let mut bad = sample();
    bad[1].pop();
    assert!(encode_paths::<SC, _>(&bad, 2, &mut Vec::new()).is_err());
}

#[test]
fn compact_paths_wide_indices() {
    // 300 distinct digests at one level: two-byte indices.
    let paths: Vec<MerkleProof<Digest>> = (0..300).map(|i| vec![digest(i)]).collect();
    let mut v = Vec::new();
    encode_paths::<SC, _>(&paths, 1, &mut v).unwrap();
    assert_eq!(v.len(), 4 + 300 * DIGEST_BYTES + 2 * 300);
    assert_eq!(decode_paths::<SC, _>(&mut v.as_slice(), 300, 1).unwrap(), paths);
}

//! z0 fork, feature `pq128`: packed (SIMD) leaf hashing and Merkle layers for the PQ inner hasher
//! `openvm_stark_backend::hasher_p24::P24MerkleHasher` (Poseidon2-BabyBear-24, 16-element digests).
//!
//! Same structure as the Poseidon2-16 fast paths in `merkle.rs`: `P::WIDTH` rows (or nodes) are
//! hashed at once in the lanes of `<BabyBear as Field>::Packing` (8 lanes with AVX2, 16 with
//! AVX-512, 4 with NEON, 1 without SIMD). The hash is the backend's own generic definition
//! (`P24Sponge::hash_generic` / `hash_pair`), instantiated with the packed type, so the packed and
//! scalar results are identical by construction; `check_matches_scalar` additionally compares one
//! output against the configured hasher before a tree is used.

use openvm_stark_backend::{
    hasher::MerkleHasher,
    hasher_p24::{P24MerkleHasher, P24Sponge, P24_DIGEST_SIZE},
};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear};
use p3_field::{Field, PackedValue, PrimeCharacteristicRing};
use p3_maybe_rayon::prelude::*;
use p3_util::log2_strict_usize;

type P = <BabyBear as Field>::Packing;
type D16 = [BabyBear; P24_DIGEST_SIZE];

/// True iff `H` is exactly the PQ inner hasher.
pub(crate) fn is_p24<H: 'static>() -> bool {
    std::any::TypeId::of::<H>() == std::any::TypeId::of::<P24MerkleHasher>()
}

fn leaf_sponge() -> P24Sponge {
    P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG)
}

fn node_sponge() -> P24Sponge {
    P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::NODE_TAG)
}

/// Panics if the configured hasher is not the default-constant P24 hasher this module assumes.
pub(crate) fn check_matches_scalar(hasher: &P24MerkleHasher) {
    let probe: Vec<BabyBear> = (0..11u32).map(BabyBear::from_u32).collect();
    let d: D16 = core::array::from_fn(|i| BabyBear::from_usize(i + 7));
    assert!(
        hasher.hash_slice(&probe) == leaf_sponge().hash_generic(probe.iter().copied())
            && hasher.compress(d, d) == node_sponge().hash_pair(&d, &d),
        "P24 fast path requires the default Poseidon2-BabyBear-24 constants"
    );
}

/// Packed row hashing: leaf `r` is `H(row_r || salt_{r mod query_stride})`, zero rows for padding.
pub(crate) fn hash_rows_packed_p24(
    rm_vals: &[BabyBear],
    width: usize,
    codeword_height: usize,
    num_leaves: usize,
    salts: &[BabyBear],
    salt_width: usize,
    salt_group: impl Fn(usize) -> usize + Sync,
) -> Vec<D16> {
    let sponge = leaf_sponge();
    let pack_width = P::WIDTH;
    let mut digests = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; num_leaves];
    let elem = |row: usize, col: usize| -> BabyBear {
        if col >= width {
            salts[salt_group(row) * salt_width + (col - width)]
        } else if row < codeword_height {
            rm_vals[row * width + col]
        } else {
            BabyBear::ZERO
        }
    };
    digests
        .par_chunks_mut(pack_width)
        .enumerate()
        .for_each(|(chunk_idx, digest_chunk)| {
            let base_row = chunk_idx * pack_width;
            if digest_chunk.len() == pack_width {
                let packed: [P; P24_DIGEST_SIZE] = sponge.hash_generic(
                    (0..width + salt_width).map(|col| P::from_fn(|lane| elem(base_row + lane, col))),
                );
                for (lane, digest) in digest_chunk.iter_mut().enumerate() {
                    for d in 0..P24_DIGEST_SIZE {
                        digest[d] = packed[d].as_slice()[lane];
                    }
                }
            } else {
                for (lane, digest) in digest_chunk.iter_mut().enumerate() {
                    let row = base_row + lane;
                    *digest = sponge.hash_generic((0..width + salt_width).map(|col| elem(row, col)));
                }
            }
        });
    digests
}

fn compress_layer(sponge: &P24Sponge, n: usize, pair: impl Fn(usize) -> (D16, D16) + Sync) -> Vec<D16> {
    let pack_width = P::WIDTH;
    let mut out = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; n];
    out.par_chunks_mut(pack_width)
        .enumerate()
        .for_each(|(chunk_idx, out_chunk)| {
            let base = chunk_idx * pack_width;
            if out_chunk.len() == pack_width {
                let pairs: Vec<(D16, D16)> = (0..pack_width).map(|lane| pair(base + lane)).collect();
                let l: [P; P24_DIGEST_SIZE] =
                    core::array::from_fn(|d| P::from_fn(|lane| pairs[lane].0[d]));
                let r: [P; P24_DIGEST_SIZE] =
                    core::array::from_fn(|d| P::from_fn(|lane| pairs[lane].1[d]));
                let res = sponge.hash_pair(&l, &r);
                for (lane, o) in out_chunk.iter_mut().enumerate() {
                    for d in 0..P24_DIGEST_SIZE {
                        o[d] = res[d].as_slice()[lane];
                    }
                }
            } else {
                for (lane, o) in out_chunk.iter_mut().enumerate() {
                    let (l, r) = pair(base + lane);
                    *o = sponge.hash_pair(&l, &r);
                }
            }
        });
    out
}

/// Packed Merkle digest layers; same layout as `merkle::build_digest_layers_scalar`.
pub(crate) fn build_digest_layers_packed_p24(row_hashes: Vec<D16>, rows_per_query: usize) -> Vec<Vec<D16>> {
    let _span = tracing::info_span!("p24_packed_layers", lanes = P::WIDTH).entered();
    upper_layers_p24(group_digests_p24(row_hashes, rows_per_query))
}

/// The digest of each query group `y`: rows `y + t * qs`, `qs = row_hashes.len() / rows_per_query`.
pub(crate) fn group_digests_p24(row_hashes: Vec<D16>, rows_per_query: usize) -> Vec<D16> {
    let sponge = node_sponge();
    let qs = row_hashes.len() / rows_per_query;
    let mut prev = row_hashes;
    for _ in 0..log2_strict_usize(rows_per_query) {
        let p = &prev;
        let next = compress_layer(&sponge, p.len() / 2, |i| {
            let (x, y) = (i / qs, i % qs);
            (p[2 * x * qs + y], p[(2 * x + 1) * qs + y])
        });
        prev = next;
    }
    prev
}

/// The layers from the query-group digests up to the root.
pub(crate) fn upper_layers_p24(leaves: Vec<D16>) -> Vec<Vec<D16>> {
    let sponge = node_sponge();
    let mut layers = vec![leaves];
    while layers.last().unwrap().len() > 1 {
        let p = layers.last().unwrap();
        let next = compress_layer(&sponge, p.len() / 2, |i| (p[2 * i], p[2 * i + 1]));
        layers.push(next);
    }
    layers
}

//! The Merkle path AIR equals the native `merkle_verify` and proves under the PQ engine.

use std::sync::Arc;

use openvm_stark_backend::{
    hasher::MerkleHasher,
    hasher_p24::{p24_merkle_hasher, P24Digest},
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{
        dummy_airs::interaction::dummy_interaction_air::{DummyInteractionChip, DummyInteractionData},
        TestFixture,
    },
    verifier::whir::merkle_verify,
    AirRef, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_recursion::merkle::{merkle_rows, merkle_trace, MerklePath, MerklePathAir};

type SC = Pq128InnerConfig;
const LEAF_BUS: u16 = 5;
const ROOT_BUS: u16 = 6;

/// A native tree over random leaves: all layers, leaf layer first.
fn tree(seed: u64, depth: usize) -> Vec<Vec<P24Digest>> {
    let hasher = p24_merkle_hasher();
    let mut rng = StdRng::seed_from_u64(seed);
    let leaves: Vec<P24Digest> = (0..1usize << depth)
        .map(|_| {
            let row: Vec<BabyBear> = (0..13).map(|_| BabyBear::from_u32(rng.random_range(0..2_013_265_921))).collect();
            hasher.hash_slice(&row)
        })
        .collect();
    let mut layers = vec![leaves];
    while layers.last().unwrap().len() > 1 {
        let prev = layers.last().unwrap();
        layers.push(prev.chunks_exact(2).map(|c| hasher.compress(c[0], c[1])).collect());
    }
    layers
}

fn path(layers: &[Vec<P24Digest>], index: u32) -> MerklePath {
    let siblings = (0..layers.len() - 1).map(|l| layers[l][((index >> l) ^ 1) as usize]).collect();
    MerklePath { leaf: layers[0][index as usize], index, siblings }
}

/// Paths into two trees of different depths, with the roots they must lead to.
fn paths() -> (Vec<MerklePath>, Vec<P24Digest>) {
    let mut rng = StdRng::seed_from_u64(11);
    let (t6, t9) = (tree(1, 6), tree(2, 9));
    let mut out = Vec::new();
    let mut roots = Vec::new();
    for i in 0..12 {
        let t = if i % 2 == 0 { &t6 } else { &t9 };
        let index = rng.random_range(0..t[0].len() as u32);
        out.push(path(t, index));
        roots.push(t.last().unwrap()[0]);
    }
    // The two extreme indices.
    out.push(path(&t9, 0));
    roots.push(t9.last().unwrap()[0]);
    out.push(path(&t9, 511));
    roots.push(t9.last().unwrap()[0]);
    (out, roots)
}

fn log_rows(paths: &[MerklePath]) -> usize {
    let depths: Vec<usize> = paths.iter().map(|p| p.siblings.len()).collect();
    merkle_rows(&depths).next_power_of_two().trailing_zeros() as usize
}

#[test]
fn trace_roots_equal_native_merkle_verify() {
    let hasher = p24_merkle_hasher();
    let (paths, roots) = paths();
    let (_, computed) = merkle_trace(&paths, log_rows(&paths));
    assert_eq!(computed, roots);
    for (p, root) in paths.iter().zip(&roots) {
        merkle_verify(&hasher, *root, p.index, p.leaf, &p.siblings).expect("native path verifies");
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    Sibling,
    Index,
    Root,
    Leaf,
}

struct MerkleFixture {
    paths: Vec<MerklePath>,
    roots: Vec<P24Digest>,
    tamper: Tamper,
}

fn digest_u32(d: &P24Digest) -> Vec<u32> {
    d.iter().map(|x| x.as_canonical_u32()).collect()
}

impl MerkleFixture {
    fn new(tamper: Tamper) -> Self {
        let (paths, roots) = paths();
        Self { paths, roots, tamper }
    }

    /// The other sides of the two buses: `(path, leaf)` (sent) and `(path, index, root)` (received), as the query
    /// logic of the verifier circuit will state them.
    fn receivers(&self) -> (DummyInteractionChip<SC>, DummyInteractionChip<SC>) {
        let n = self.paths.len().next_power_of_two();
        let mut count = vec![0u32; n];
        let mut leaf_fields = vec![vec![0u32; 17]; n];
        let mut root_fields = vec![vec![0u32; 18]; n];
        for (i, (p, root)) in self.paths.iter().zip(&self.roots).enumerate() {
            count[i] = 1;
            leaf_fields[i] = [vec![i as u32], digest_u32(&p.leaf)].concat();
            root_fields[i] = [vec![i as u32, p.index], digest_u32(root)].concat();
        }
        match self.tamper {
            Tamper::Index => root_fields[3][1] ^= 1,
            Tamper::Root => root_fields[3][2] = (root_fields[3][2] + 1) % 2_013_265_921,
            Tamper::Leaf => leaf_fields[3][1] = (leaf_fields[3][1] + 1) % 2_013_265_921,
            _ => {}
        }
        let mut leaf = DummyInteractionChip::new_without_partition(17, true, LEAF_BUS);
        leaf.load_data(DummyInteractionData { count: count.clone(), fields: leaf_fields });
        let mut root = DummyInteractionChip::new_without_partition(18, false, ROOT_BUS);
        root.load_data(DummyInteractionData { count, fields: root_fields });
        (leaf, root)
    }
}

impl TestFixture<SC> for MerkleFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let depths: Vec<usize> = self.paths.iter().map(|p| p.siblings.len()).collect();
        let (leaf, root) = self.receivers();
        vec![
            Arc::new(MerklePathAir::new(LEAF_BUS, ROOT_BUS, &depths, log_rows(&self.paths))),
            leaf.air(),
            root.air(),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let mut paths = self.paths.clone();
        if self.tamper == Tamper::Sibling {
            paths[3].siblings[2][5] += BabyBear::ONE;
        }
        let (trace, _) = merkle_trace(&paths, log_rows(&paths));
        let (leaf, root) = self.receivers();
        ProvingContext::new(vec![
            (0, AirProvingContext::simple(ColMajorMatrix::from_row_major(&trace), vec![])),
            (1, leaf.generate_proving_ctx()),
            (2, root.generate_proving_ctx()),
        ])
    }
}

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = MerkleFixture::new(tamper);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn merkle_air_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let (vk, proof) = MerkleFixture::new(Tamper::None).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("Merkle path AIR proof verifies");
}

#[test]
fn wrong_sibling_is_refused() {
    assert!(!accepted(Tamper::Sibling));
}

#[test]
fn wrong_index_is_refused() {
    assert!(!accepted(Tamper::Index));
}

#[test]
fn wrong_root_is_refused() {
    assert!(!accepted(Tamper::Root));
}

#[test]
fn wrong_leaf_is_refused() {
    assert!(!accepted(Tamper::Leaf));
}

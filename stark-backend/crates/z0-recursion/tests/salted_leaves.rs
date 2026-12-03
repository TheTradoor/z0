//! Salted leaves (`hiding-merkle`): the leaf hash AIR absorbs the query's salt after the data, as
//! the native `hiding::salted_leaf_input` does, and offers only the data to the algebra.

use std::sync::Arc;

use openvm_stark_backend::{
    hasher::MerkleHasher,
    hasher_p24::p24_merkle_hasher,
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{
        dummy_airs::interaction::dummy_interaction_air::{DummyInteractionChip, DummyInteractionData},
        TestFixture,
    },
    AirRef, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_recursion::{
    ef10::D,
    merkle::Digest,
    whir_hash::{leaf_hash_trace, leaf_rows, node_trace, CosetOpening, HashPlan, LeafHashAir, LeafKind, NodeAir, ROWS_PER_NODE},
};

type SC = Pq128InnerConfig;
const VALUE_BUS: u16 = 8;
const CELL_BUS: u16 = 12;
const DIGEST_BUS: u16 = 17;

fn log2_rows(n: usize) -> usize {
    n.max(1).next_power_of_two().trailing_zeros() as usize
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tamper {
    None,
    /// The expected query digest is the one of another salt.
    OtherSalt,
    /// The algebra expects the first salt element as one more cell.
    SaltAsCell,
}

struct SaltFixture {
    plan: HashPlan,
    /// `(digest id, digest)` of every query digest, computed with the native hasher.
    expected: Vec<(usize, Digest)>,
    tamper: Tamper,
}

impl SaltFixture {
    fn new(tamper: Tamper) -> Self {
        let hasher = p24_merkle_hasher();
        let mut rng = StdRng::seed_from_u64(11);
        let mut random = |n: usize| -> Vec<BabyBear> { (0..n).map(|_| BabyBear::from_u32(rng.random_range(0..2_013_265_921))).collect() };
        // (round, row width, salt elements): rows shorter and longer than a block, salts of one
        // and two extension elements for the codeword values, and one unsalted tree.
        let cases = [(0, 5, 8), (0, 19, 8), (0, 16, 16), (0, 7, 0), (1, D, 10), (2, D, 20), (1, D, 0)];
        let mut cosets = Vec::new();
        let mut expected = Vec::new();
        for (g, &(round, width, salt_len)) in cases.iter().enumerate() {
            let leaves: Vec<Vec<BabyBear>> = (0..4).map(|_| random(width)).collect();
            let salt = random(salt_len);
            let mut used = salt.clone();
            if tamper == Tamper::OtherSalt && g == 1 {
                used[3] += BabyBear::ONE;
            }
            // The native leaf: `hash_slice(salted_leaf_input(row, salt))`, then `tree_compress`.
            let digests = leaves.iter().map(|l| hasher.hash_slice(&[l.as_slice(), used.as_slice()].concat())).collect();
            expected.push((g * 8 + 1, hasher.tree_compress(digests)));
            cosets.push(CosetOpening { round, query: g, tree: 0, commit: 0, leaves, salt, index: 0, siblings: vec![] });
        }
        Self { plan: HashPlan::new(&cosets), expected, tamper }
    }

    fn outside(&self) -> [DummyInteractionChip<SC>; 3] {
        let mut cells: Vec<Vec<u32>> = Vec::new();
        let mut values: Vec<Vec<u32>> = Vec::new();
        for (shape, input) in self.plan.leaf_shapes.iter().zip(&self.plan.leaf_inputs) {
            let v: Vec<u32> = input.iter().map(|x| x.as_canonical_u32()).collect();
            match shape.kind {
                LeafKind::Cells { query, j, tree } => {
                    let n = if self.tamper == Tamper::SaltAsCell && query == 0 && j == 0 { shape.len + 1 } else { shape.len };
                    cells.extend(v[..n].iter().enumerate().map(|(c, &x)| vec![query as u32, j as u32, tree as u32, c as u32, x]));
                }
                LeafKind::Value { round, query, j } => values.push([vec![round as u32, query as u32, j as u32], v[..D].to_vec()].concat()),
            }
        }
        let digests: Vec<Vec<u32>> = self
            .expected
            .iter()
            .map(|(id, d)| [vec![*id as u32], d.iter().map(|x| x.as_canonical_u32()).collect()].concat())
            .collect();
        let chip = |bus: u16, mut fields: Vec<Vec<u32>>| {
            let width = fields[0].len();
            let mut count = vec![1; fields.len()];
            let n = fields.len().next_power_of_two();
            fields.resize(n, vec![0; width]);
            count.resize(n, 0);
            let mut c = DummyInteractionChip::new_without_partition(width, false, bus);
            c.load_data(DummyInteractionData { count, fields });
            c
        };
        [chip(CELL_BUS, cells), chip(VALUE_BUS, values), chip(DIGEST_BUS, digests)]
    }
}

impl TestFixture<SC> for SaltFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let p = &self.plan;
        let mut airs: Vec<AirRef<SC>> = vec![
            Arc::new(LeafHashAir::new(CELL_BUS, VALUE_BUS, DIGEST_BUS, &p.leaf_shapes, log2_rows(leaf_rows(&p.leaf_shapes)))),
            Arc::new(NodeAir::new(DIGEST_BUS, &p.nodes, log2_rows(p.nodes.len() * ROWS_PER_NODE))),
        ];
        airs.extend(self.outside().iter().map(|c| c.air()));
        airs
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let p = &self.plan;
        let traces = [
            leaf_hash_trace(&p.leaf_inputs, log2_rows(leaf_rows(&p.leaf_shapes))).0,
            node_trace(&p.node_inputs, log2_rows(p.nodes.len() * ROWS_PER_NODE)).0,
        ];
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = traces
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        for (i, c) in self.outside().iter().enumerate() {
            per_air.push((2 + i, c.generate_proving_ctx()));
        }
        ProvingContext::new(per_air)
    }
}

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(12).unwrap()));
    let fx = SaltFixture::new(tamper);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn salted_leaves_hash_to_the_native_query_digest() {
    assert!(accepted(Tamper::None));
}

#[test]
fn another_salt_gives_another_digest() {
    assert!(!accepted(Tamper::OtherSalt));
}

#[test]
fn the_salt_is_not_offered_as_data() {
    assert!(!accepted(Tamper::SaltAsCell));
}

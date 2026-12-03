//! Poseidon2-BabyBear-24 sponge AIR (M5 step 1, plan 13.14): the in-circuit counterpart of the
//! inner configuration's leaf hash and node compression
//! ([`openvm_stark_backend::hasher_p24::P24Sponge`]).
//!
//! One row per permutation. The first [`P24_COLS`] columns are Plonky3's `Poseidon2Air` (width 24,
//! x^7 S-box, 4 + 4 full rounds, 21 partial rounds, the constants of
//! `default_babybear_poseidon2_24`), then `block[8]`, the elements absorbed by the row.
//!
//! Preprocessed per row: `[first, cont, tag, m_0 .. m_7]`.
//! * `first`: the row starts a hash. Its permutation input is `(m_i block_i)_{i<8}`, then zeros,
//!   with `tag` in the last capacity element (overwrite-mode sponge with a zero IV and the domain
//!   tag, exactly `P24Sponge::hash_generic`; tag 0 = leaf, 1 = node).
//! * `cont`: the row continues the previous row's hash. The rate positions with `m_i = 1` are
//!   overwritten by `block_i`; every other position carries the previous permutation output.
//!   Padding-free: a short last block leaves the remaining rate positions unchanged.
//! * The digest of a hash is the first 16 output elements of its last row.
//!
//! The shape (which rows start or continue a hash, how many elements each row absorbs) is fixed
//! by the verifier circuit and is therefore preprocessed. The absorbed values and the digests are
//! witness data that later components (Merkle paths, the transcript) connect to by buses.

use std::borrow::Borrow;

use openvm_stark_backend::{
    air_builders::sub::SubAirBuilder,
    interaction::InteractionBuilder,
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    p3_symmetric::Permutation,
    PartitionedBaseAir,
};
use p3_baby_bear::{
    default_babybear_poseidon2_24, BabyBear, GenericPoseidon2LinearLayersBabyBear,
    BABYBEAR_RC24_EXTERNAL_FINAL, BABYBEAR_RC24_EXTERNAL_INITIAL, BABYBEAR_RC24_INTERNAL,
};
use p3_poseidon2_air::{generate_trace_rows, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};

/// Permutation width.
pub const WIDTH: usize = 24;
/// Sponge rate.
pub const RATE: usize = 8;
/// Digest length (elements).
pub const DIGEST: usize = 16;
const HALF_FULL: usize = 4;
/// S-box registers of the permutation AIR. With none, an S-box `x^7` is one constraint of degree
/// 7 and a permutation row has 237 columns instead of 450; the circuit then needs
/// [] in the parameters of the proof system that proves it.
pub const SBOX_REGISTERS: usize = 0;
/// The largest constraint degree of the AIRs of this crate (the Poseidon2 S-box).
pub const MAX_CONSTRAINT_DEGREE: usize = 7;

pub type P24PermAir = Poseidon2Air<BabyBear, GenericPoseidon2LinearLayersBabyBear, WIDTH, 7, SBOX_REGISTERS, 4, 21>;
pub type P24Cols<T> = Poseidon2Cols<T, WIDTH, 7, SBOX_REGISTERS, 4, 21>;
/// Columns of one Poseidon2-24 permutation row.
pub const P24_COLS: usize = num_cols::<WIDTH, 7, SBOX_REGISTERS, 4, 21>();
/// First column of `block[8]`.
pub const BLOCK: usize = P24_COLS;
/// Main width of the sponge AIR.
pub const SPONGE_WIDTH: usize = BLOCK + RATE;

const P_FIRST: usize = 0;
const P_CONT: usize = 1;
const P_TAG: usize = 2;
const P_MASK: usize = 3;
/// Preprocessed width of the sponge AIR.
pub const SPONGE_PREP_WIDTH: usize = P_MASK + RATE;

/// The round constants of `default_babybear_poseidon2_24` (the native `Perm24`).
pub fn constants() -> RoundConstants<BabyBear, WIDTH, 4, 21> {
    RoundConstants::new(BABYBEAR_RC24_EXTERNAL_INITIAL, BABYBEAR_RC24_INTERNAL, BABYBEAR_RC24_EXTERNAL_FINAL)
}

/// Output element `i` of a permutation row.
pub fn output<T: Clone>(c: &P24Cols<T>, i: usize) -> T {
    c.ending_full_rounds[HALF_FULL - 1].post[i].clone()
}

/// `Poseidon2Air` implements `BaseAir<BabyBear>` only; `SubAirBuilder` needs `BaseAir<Var>`.
pub struct P24Sub(pub P24PermAir);

impl<T> BaseAir<T> for P24Sub {
    fn width(&self) -> usize {
        P24_COLS
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for P24Sub {
    fn eval(&self, builder: &mut AB) {
        self.0.eval(builder);
    }
}

/// One hash of the sponge: domain tag and absorbed elements (non-empty).
#[derive(Clone, Debug)]
pub struct SpongeHash {
    pub tag: u32,
    pub input: Vec<BabyBear>,
}

/// The sponge AIR for a fixed sequence of hash shapes (lengths and tags).
pub struct P24SpongeAir {
    perm: P24Sub,
    prep: RowMajorMatrix<BabyBear>,
}

impl P24SpongeAir {
    /// The AIR for hashes with the given `(tag, input length)` shapes, padded to `2^log_rows` rows
    /// (at least the number of permutations needed).
    pub fn new(shapes: &[(u32, usize)], log_rows: usize) -> Self {
        let rows = 1usize << log_rows;
        let mut prep = vec![BabyBear::ZERO; rows * SPONGE_PREP_WIDTH];
        let mut row = 0;
        for &(tag, len) in shapes {
            assert!(len > 0, "empty sponge input");
            let blocks = len.div_ceil(RATE);
            for b in 0..blocks {
                assert!(row < rows, "sponge AIR: more permutations than rows");
                let p = &mut prep[row * SPONGE_PREP_WIDTH..(row + 1) * SPONGE_PREP_WIDTH];
                p[P_FIRST] = BabyBear::from_bool(b == 0);
                p[P_CONT] = BabyBear::from_bool(b > 0);
                p[P_TAG] = BabyBear::from_u32(tag);
                for i in 0..RATE.min(len - b * RATE) {
                    p[P_MASK + i] = BabyBear::ONE;
                }
                row += 1;
            }
        }
        // Padding rows: `first` with nothing absorbed (input all zero, tag 0).
        for r in row..rows {
            prep[r * SPONGE_PREP_WIDTH + P_FIRST] = BabyBear::ONE;
        }
        Self {
            perm: P24Sub(Poseidon2Air::new(constants())),
            prep: RowMajorMatrix::new(prep, SPONGE_PREP_WIDTH),
        }
    }
}

impl BaseAirWithPublicValues<BabyBear> for P24SpongeAir {}
impl PartitionedBaseAir<BabyBear> for P24SpongeAir {}
impl BaseAir<BabyBear> for P24SpongeAir {
    fn width(&self) -> usize {
        SPONGE_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for P24SpongeAir {
    fn eval(&self, builder: &mut AB) {
        {
            let mut sub = SubAirBuilder::<AB, P24Sub, AB::Var>::new(builder, 0..P24_COLS);
            self.perm.eval(&mut sub);
        }
        let prep = builder.preprocessed();
        let (pl, pn) = (prep.row_slice(0).unwrap(), prep.row_slice(1).unwrap());
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let pn: Vec<AB::Expr> = pn.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let lc: &P24Cols<AB::Var> = local[..P24_COLS].borrow();
        let nc: &P24Cols<AB::Var> = next[..P24_COLS].borrow();

        // First row of a hash: (m_i block_i), zeros, tag in the last capacity element.
        for i in 0..WIDTH {
            let expected: AB::Expr = if i < RATE {
                p[P_MASK + i].clone() * local[BLOCK + i].into()
            } else if i == WIDTH - 1 {
                p[P_TAG].clone()
            } else {
                AB::Expr::ZERO
            };
            builder.assert_zero(p[P_FIRST].clone() * (lc.inputs[i].into() - expected));
        }
        // Continuation (flag on the next row): absorbed rate positions take next.block, all other
        // positions carry this row's output. The wrap-around pair (last row, first row) is excluded
        // without a transition selector, which keeps the degree at 3: the first row always has
        // `first = 1`, `cont = 0`.
        for i in 0..WIDTH {
            let carried: AB::Expr = output(lc, i).into();
            let expected: AB::Expr = if i < RATE {
                let m = pn[P_MASK + i].clone();
                m.clone() * next[BLOCK + i].into() + (AB::Expr::ONE - m) * carried
            } else {
                carried
            };
            builder.assert_zero(pn[P_CONT].clone() * (nc.inputs[i].into() - expected));
        }
        // A row neither starts nor continues a hash only if ... never: every row does one of the
        // two (the shape is preprocessed), so no further selector is needed.
    }
}

/// Main trace of the sponge AIR for `hashes` (shapes must match the AIR), and the digests.
pub fn sponge_trace(hashes: &[SpongeHash], log_rows: usize) -> (RowMajorMatrix<BabyBear>, Vec<[BabyBear; DIGEST]>) {
    let rows = 1usize << log_rows;
    let perm = default_babybear_poseidon2_24();
    let mut inputs: Vec<[BabyBear; WIDTH]> = Vec::with_capacity(rows);
    let mut blocks: Vec<[BabyBear; RATE]> = Vec::with_capacity(rows);
    let mut digests = Vec::with_capacity(hashes.len());
    for h in hashes {
        assert!(!h.input.is_empty(), "empty sponge input");
        let mut state = [BabyBear::ZERO; WIDTH];
        state[WIDTH - 1] = BabyBear::from_u32(h.tag);
        for chunk in h.input.chunks(RATE) {
            let mut block = [BabyBear::ZERO; RATE];
            block[..chunk.len()].copy_from_slice(chunk);
            state[..chunk.len()].copy_from_slice(chunk);
            inputs.push(state);
            blocks.push(block);
            perm.permute_mut(&mut state);
        }
        digests.push(core::array::from_fn(|i| state[i]));
    }
    assert!(inputs.len() <= rows, "sponge trace: more permutations than rows");
    inputs.resize(rows, [BabyBear::ZERO; WIDTH]);
    blocks.resize(rows, [BabyBear::ZERO; RATE]);
    let p24 = generate_trace_rows::<BabyBear, GenericPoseidon2LinearLayersBabyBear, WIDTH, 7, SBOX_REGISTERS, 4, 21>(
        inputs,
        &constants(),
        0,
    );
    let mut values = Vec::with_capacity(rows * SPONGE_WIDTH);
    for (r, block) in blocks.iter().enumerate() {
        values.extend_from_slice(&p24.row_slice(r).unwrap());
        values.extend_from_slice(block);
    }
    (RowMajorMatrix::new(values, SPONGE_WIDTH), digests)
}

/// Number of permutation rows `hashes` need.
pub fn sponge_rows(shapes: &[(u32, usize)]) -> usize {
    shapes.iter().map(|&(_, len)| len.div_ceil(RATE)).sum()
}

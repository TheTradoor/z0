//! Poseidon2-BabyBear-24 sponge commitment AIR for the d2 key binding (`C_A`, `C_T`, see
//! `mldsa::poseidon2_commit`): rate 8, capacity 16, `state[8] = tag`, `state[9] = length`,
//! 16-element output (two squeezes of 8) encoded as 64 bytes (u32 little-endian).
//!
//! One row per permutation: Plonky3's `Poseidon2Air` (width 24, x^7 S-box, 4 + 4 full rounds,
//! 21 partial rounds; the constants of `default_babybear_poseidon2_24`) on the first columns,
//! then `vals[8]` (the absorbed coefficients), `bytes[32]` and `mult[32]`.
//!
//! Preprocessed per row: `[real, first, absorb, cont, out, tag, len, poly, stage, idx, obj, off]`.
//! * first row of a commitment: `inputs = (vals, tag, len, 0, ...)`;
//! * continuing rows (`cont`): `inputs = prev_output + (vals, 0, ...)`; `vals = 0` on squeeze rows;
//! * absorb rows send each value on POLY as `(poly, stage, idx + l, vals[l])`: the committed
//!   coefficients are produced here and consumed by the ML-DSA arithmetic;
//! * output rows decompose `output[0..8]` into range-checked bytes and provide them as BYTE keys
//!   `(obj, off + 4 i + j, byte)`.

use std::borrow::Borrow;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{
    air_builders::sub::SubAirBuilder,
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    p3_symmetric::Permutation,
    PartitionedBaseAir,
};
use openvm_stark_sdk::p3_baby_bear::{
    default_babybear_poseidon2_24, BabyBear, GenericPoseidon2LinearLayersBabyBear,
    BABYBEAR_RC24_EXTERNAL_FINAL, BABYBEAR_RC24_EXTERNAL_INITIAL, BABYBEAR_RC24_INTERNAL,
};
use p3_poseidon2_air::{generate_trace_rows, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};

use crate::{
    bus::{BYTE_BUS, POLY_BUS},
    bytes::Prep,
    ntt::range_bus,
};

pub const W: usize = 24;
pub const RATE: usize = 8;
type P2Air = Poseidon2Air<BabyBear, GenericPoseidon2LinearLayersBabyBear, W, 7, 1, 4, 21>;
type P2Cols<T> = Poseidon2Cols<T, W, 7, 1, 4, 21>;
pub const P2_COLS: usize = num_cols::<W, 7, 1, 4, 21>();
pub const VALS: usize = P2_COLS;
pub const BYTES: usize = VALS + RATE;
pub const MULT: usize = BYTES + 32;
pub const P2C_WIDTH: usize = MULT + 32;

// preprocessed
const P_REAL: usize = 0;
const P_FIRST: usize = 1;
const P_ABSORB: usize = 2;
const P_CONT: usize = 3;
const P_OUT: usize = 4;
const P_TAG: usize = 5;
const P_LEN: usize = 6;
const P_POLY: usize = 7;
const P_STAGE: usize = 8;
const P_IDX: usize = 9;
const P_OBJ: usize = 10;
const P_OFF: usize = 11;
pub const P2C_PREP_WIDTH: usize = 12;

pub fn constants() -> RoundConstants<BabyBear, W, 4, 21> {
    RoundConstants::new(BABYBEAR_RC24_EXTERNAL_INITIAL, BABYBEAR_RC24_INTERNAL, BABYBEAR_RC24_EXTERNAL_FINAL)
}

/// `Poseidon2Air` only implements `BaseAir<BabyBear>`; `SubAirBuilder` needs `BaseAir<Var>`.
pub struct P2Sub(pub P2Air);
impl<T> BaseAir<T> for P2Sub {
    fn width(&self) -> usize {
        P2_COLS
    }
}
impl<AB: AirBuilder<F = BabyBear>> Air<AB> for P2Sub {
    fn eval(&self, builder: &mut AB) {
        self.0.eval(builder);
    }
}

pub struct P2CommitAir {
    pub p2: P2Sub,
    pub prep: Prep,
}

impl BaseAirWithPublicValues<BabyBear> for P2CommitAir {}
impl PartitionedBaseAir<BabyBear> for P2CommitAir {}
impl BaseAir<BabyBear> for P2CommitAir {
    fn width(&self) -> usize {
        P2C_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.matrix())
    }
}

fn output<T: Copy>(c: &P2Cols<T>, i: usize) -> T {
    c.ending_full_rounds[3].post[i]
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for P2CommitAir {
    fn eval(&self, builder: &mut AB) {
        {
            let mut sub = SubAirBuilder::<AB, P2Sub, AB::Var>::new(builder, 0..P2_COLS);
            self.p2.eval(&mut sub);
        }
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let pn = prep.row_slice(1).unwrap();
        let pn: Vec<AB::Expr> = pn.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let lc: &P2Cols<AB::Var> = local[..P2_COLS].borrow();
        let nc: &P2Cols<AB::Var> = next[..P2_COLS].borrow();
        let v = |row: &[AB::Var], c: usize| -> AB::Expr { row[c].into() };

        // squeeze rows absorb nothing
        for l in 0..RATE {
            builder.assert_zero((AB::Expr::ONE - p[P_ABSORB].clone()) * v(local, VALS + l));
        }
        // first row of a commitment: (vals, tag, len, 0...)
        for i in 0..W {
            let expected = if i < RATE {
                v(local, VALS + i)
            } else if i == RATE {
                p[P_TAG].clone()
            } else if i == RATE + 1 {
                p[P_LEN].clone()
            } else {
                AB::Expr::ZERO
            };
            builder.assert_zero(p[P_FIRST].clone() * (lc.inputs[i].into() - expected));
        }
        // continuation: next.inputs = local.output + next.vals (rate part)
        for i in 0..W {
            let add = if i < RATE { v(next, VALS + i) } else { AB::Expr::ZERO };
            builder
                .when_transition()
                .assert_zero(pn[P_CONT].clone() * (nc.inputs[i].into() - output(lc, i).into() - add));
        }
        // absorbed values on POLY
        let poly_bus = PermutationCheckBus::new(POLY_BUS);
        for l in 0..RATE {
            poly_bus.send(
                builder,
                [p[P_POLY].clone(), p[P_STAGE].clone(), p[P_IDX].clone() + AB::Expr::from_usize(l), v(local, VALS + l)],
                p[P_ABSORB].clone(),
            );
        }
        // output bytes
        let rb = range_bus();
        let byte_bus = LookupBus::new(BYTE_BUS);
        for i in 0..RATE {
            let mut acc = AB::Expr::ZERO;
            for j in 0..4 {
                let b = v(local, BYTES + 4 * i + j);
                acc += b.clone() * AB::Expr::from_u32(1 << (8 * j));
                rb.range_check(b.clone(), 8).eval(builder, p[P_OUT].clone());
                let mult = v(local, MULT + 4 * i + j);
                builder.assert_zero(mult.clone() * (AB::Expr::ONE - p[P_OUT].clone()));
                byte_bus.add_key_with_lookups(
                    builder,
                    [p[P_OBJ].clone(), p[P_OFF].clone() + AB::Expr::from_usize(4 * i + j), b],
                    mult,
                );
            }
            builder.assert_zero(p[P_OUT].clone() * (acc - output(lc, i).into()));
        }
        let _ = p[P_REAL].clone();
    }
}

/// One commitment instance: tag, coefficients (multiple of 8), POLY coordinates of the
/// coefficients (`poly(j)` and index for flattened position j, all at `stage`), output object.
pub struct CommitSpec {
    pub tag: u32,
    pub values: Vec<u64>,
    /// flattened position -> (poly, index); positions 8k..8k+7 must share a poly with
    /// consecutive indices
    pub coord: Box<dyn Fn(usize) -> (u32, u32)>,
    pub stage: u32,
    pub obj: u32,
}

/// Build the commitment AIR and its trace. `byte_mult(obj, off)` gives the BYTE lookup counts of
/// the output bytes; range lookups are recorded in `rc`. Returns (air, trace, commitments).
pub fn build_p2commit(
    specs: &[CommitSpec],
    byte_mult: &dyn Fn(u32, usize) -> u32,
    rc: &VariableRangeCheckerChip,
) -> (P2CommitAir, RowMajorMatrix<BabyBear>, Vec<[u8; 64]>) {
    let perm = default_babybear_poseidon2_24();
    let mut prep = Prep::new(P2C_PREP_WIDTH);
    let mut inputs: Vec<[BabyBear; W]> = vec![];
    let mut vals: Vec<[u64; RATE]> = vec![];
    let mut outs: Vec<Option<(u32, u32)>> = vec![];
    let mut commitments = vec![];
    for s in specs {
        assert_eq!(s.values.len() % RATE, 0);
        let mut st = [BabyBear::ZERO; W];
        st[8] = BabyBear::from_u32(s.tag);
        st[9] = BabyBear::from_u32(s.values.len() as u32);
        let n = s.values.len() / RATE;
        let mut out_bytes = [0u8; 64];
        for k in 0..=n {
            let absorb = k < n;
            let mut chunk = [0u64; RATE];
            if absorb {
                chunk.copy_from_slice(&s.values[RATE * k..RATE * (k + 1)]);
                for l in 0..RATE {
                    st[l] += BabyBear::from_u64(chunk[l]);
                }
            }
            inputs.push(st);
            vals.push(chunk);
            perm.permute_mut(&mut st);
            let out = if k == n - 1 { Some(0) } else if k == n { Some(32) } else { None };
            if let Some(off) = out {
                for i in 0..RATE {
                    out_bytes[off + 4 * i..off + 4 * i + 4].copy_from_slice(&st[i].as_canonical_u32().to_le_bytes());
                }
            }
            outs.push(out.map(|o| (s.obj, o as u32)));
            let (poly, idx) = if absorb { (s.coord)(RATE * k) } else { (0, 0) };
            if absorb {
                for l in 1..RATE {
                    assert_eq!((s.coord)(RATE * k + l), (poly, idx + l as u32));
                }
            }
            prep.push(&[
                1,
                (k == 0) as u32,
                absorb as u32,
                (k > 0) as u32,
                out.is_some() as u32,
                s.tag,
                s.values.len() as u32,
                poly,
                if absorb { s.stage } else { 0 },
                idx,
                out.map(|_| s.obj).unwrap_or(0),
                out.unwrap_or(0) as u32,
            ]);
        }
        commitments.push(out_bytes);
    }
    let real = inputs.len();
    let prep = prep.padded();
    let h = prep.height();
    inputs.resize(h, [BabyBear::ZERO; W]);
    let p2 = generate_trace_rows::<BabyBear, GenericPoseidon2LinearLayersBabyBear, W, 7, 1, 4, 21>(inputs, &constants(), 0);
    let mut values = BabyBear::zero_vec(h * P2C_WIDTH);
    for r in 0..h {
        let row = &mut values[r * P2C_WIDTH..(r + 1) * P2C_WIDTH];
        row[..P2_COLS].copy_from_slice(&p2.values[r * P2_COLS..(r + 1) * P2_COLS]);
        if r < real {
            for l in 0..RATE {
                row[VALS + l] = BabyBear::from_u64(vals[r][l]);
            }
            if let Some((obj, off)) = outs[r] {
                for i in 0..RATE {
                    let c: &P2Cols<BabyBear> = row[..P2_COLS].borrow();
                    let o = output(c, i).as_canonical_u32();
                    for j in 0..4 {
                        let b = (o >> (8 * j)) & 0xff;
                        row[BYTES + 4 * i + j] = BabyBear::from_u32(b);
                        rc.add_count(b, 8);
                        row[MULT + 4 * i + j] = BabyBear::from_u32(byte_mult(obj, off as usize + 4 * i + j));
                    }
                }
            }
        }
    }
    let air = P2CommitAir { p2: P2Sub(P2Air::new(constants())), prep };
    (air, RowMajorMatrix::new(values, P2C_WIDTH), commitments)
}
